//! Persistent per-interface exit restrictions for the Windows service.
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    io,
    net::SocketAddr,
    os::windows::{ffi::OsStrExt, io::AsRawSocket},
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::{
        Foundation::{FWP_E_SUBLAYER_NOT_FOUND, HANDLE},
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex, FreeMibTable,
                GetBestInterfaceEx, GetIpForwardTable2, GetIpInterfaceEntry, MIB_IPINTERFACE_ROW,
            },
            WindowsFilteringPlatform::*,
        },
        Networking::WinSock::*,
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::GUID,
};

pub(super) fn check(code: u32) -> io::Result<()> {
    if code == 0 {
        return Ok(());
    }
    Err(io::Error::from_raw_os_error(code as i32))
}

pub fn interface_index(name: &str) -> io::Result<u32> {
    let alias = wide(OsStr::new(name));
    let mut luid = Default::default();
    let mut index = 0;
    unsafe {
        check(ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid))?;
        check(ConvertInterfaceLuidToIndex(&luid, &mut index))?;
    }
    Ok(index)
}

pub fn physical_interface(destination: SocketAddr, tunnel: u32) -> io::Result<u32> {
    let addr = socket2::SockAddr::from(destination);
    let mut index = 0;
    unsafe {
        check(GetBestInterfaceEx(addr.as_ptr().cast(), &mut index))?;
    }
    if index != tunnel {
        return Ok(index);
    }
    // MeshTern's split default routes can outrank the real default on reconnect.
    default_interface(destination.is_ipv6(), tunnel)
}

pub fn default_interface(v6: bool, tunnel: u32) -> io::Result<u32> {
    let family = match v6 {
        true => AF_INET6,
        false => AF_INET,
    };
    unsafe {
        let mut table = null_mut();
        check(GetIpForwardTable2(family, &mut table))?;
        let routes =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let best = routes
            .iter()
            .filter(|r| {
                r.InterfaceIndex != tunnel && r.DestinationPrefix.PrefixLength == 0 && !r.Loopback
            })
            .filter_map(|r| {
                let mut interface = MIB_IPINTERFACE_ROW {
                    Family: family,
                    InterfaceLuid: r.InterfaceLuid,
                    ..Default::default()
                };
                if GetIpInterfaceEntry(&mut interface) != 0
                    || !interface.Connected
                    || interface.DisableDefaultRoutes
                {
                    return None;
                }
                Some((
                    u64::from(r.Metric) + u64::from(interface.Metric),
                    r.InterfaceIndex,
                ))
            })
            .min();
        FreeMibTable(table.cast());
        best.map(|(_, index)| index)
            .ok_or(io::ErrorKind::NetworkUnreachable.into())
    }
}

pub fn pin(socket: &impl AsRawSocket, index: u32, v6: bool) -> io::Result<()> {
    let (level, option, value) = match v6 {
        true => (IPPROTO_IPV6, IPV6_UNICAST_IF, index),
        false => (IPPROTO_IP, IP_UNICAST_IF, index.to_be()),
    };
    unsafe {
        if setsockopt(
            socket.as_raw_socket() as SOCKET,
            level,
            option,
            (&raw const value).cast(),
            4,
        ) == SOCKET_ERROR
        {
            return Err(io::Error::from_raw_os_error(WSAGetLastError()));
        }
    }
    Ok(())
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain([0]).collect()
}

struct Engine(HANDLE);

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}

struct Allocation<T>(*mut T);

impl<T> Drop for Allocation<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FwpmFreeMemory0((&raw mut self.0).cast());
            }
        }
    }
}

fn key(name: &str, index: usize) -> GUID {
    let id = format!("MeshTern/exit/{name}/{index}");
    let digest = ring::digest::digest(&ring::digest::SHA256, id.as_bytes());
    GUID::from_u128(u128::from_be_bytes(
        digest.as_ref()[..16].try_into().unwrap(),
    ))
}

impl Engine {
    fn open() -> Result<Self> {
        let mut handle = null_mut();
        unsafe {
            check(FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_WINNT,
                null(),
                null(),
                &mut handle,
            ))
            .context("Open the Windows Filtering Platform engine")?;
        }
        Ok(Self(handle))
    }

    fn read(&self, name: &str) -> Result<BTreeSet<IpNet>> {
        let mut layer = Allocation(null_mut());
        let code = unsafe { FwpmSubLayerGetByKey0(self.0, &key(name, 0), &mut layer.0) };
        if code as i32 == FWP_E_SUBLAYER_NOT_FOUND {
            return Ok(BTreeSet::new());
        }
        check(code)?;
        let blob = unsafe { &(*layer.0).providerData };
        ensure!(
            !blob.data.is_null() && blob.size > 0,
            "Missing MeshTern sublayer metadata"
        );
        let data = unsafe { std::slice::from_raw_parts(blob.data, blob.size as usize) };
        Ok(serde_json::from_slice(data)?)
    }

    // BFE copies the supplied strings, condition values and filter metadata during each Add call.
    fn replace(&self, name: &str, ranges: &BTreeSet<IpNet>) -> Result<()> {
        let layer_key = key(name, 0);
        let existing = self.read(name)?;
        for index in 1..=existing.len() {
            unsafe {
                check(FwpmFilterDeleteByKey0(self.0, &key(name, index)))?;
            }
        }
        if !existing.is_empty() {
            unsafe {
                check(FwpmSubLayerDeleteByKey0(self.0, &layer_key))?;
            }
        }
        if ranges.is_empty() {
            return Ok(());
        }
        let mut label = wide(OsStr::new("MeshTern managed exit"));
        let display = FWPM_DISPLAY_DATA0 {
            name: label.as_mut_ptr(),
            description: null_mut(),
        };
        let mut meta = serde_json::to_vec(ranges)?;
        let layer = FWPM_SUBLAYER0 {
            subLayerKey: layer_key,
            displayData: display,
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerData: FWP_BYTE_BLOB {
                size: meta.len() as u32,
                data: meta.as_mut_ptr(),
            },
            weight: 0xa500,
            ..Default::default()
        };
        let mut luid = Default::default();
        let mut app = Allocation(null_mut());
        let path = wide(std::env::current_exe()?.as_os_str());
        let interface = wide(OsStr::new(name));
        unsafe {
            check(ConvertInterfaceAliasToLuid(interface.as_ptr(), &mut luid))?;
            check(FwpmGetAppIdFromFileName0(path.as_ptr(), &mut app.0))?;
            check(FwpmSubLayerAdd0(self.0, &layer, null_mut()))?;
        }
        let mut id = unsafe { luid.Value };
        for (i, prefix) in ranges.iter().enumerate() {
            let mut ipv4 = FWP_V4_ADDR_AND_MASK::default();
            let mut ipv6 = FWP_V6_ADDR_AND_MASK::default();
            let (layer_key_ip, kind, range) = match prefix {
                IpNet::V4(net) => {
                    ipv4.addr = u32::from(net.network());
                    ipv4.mask = u32::from(net.netmask());
                    (
                        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                        FWP_V4_ADDR_MASK,
                        FWP_CONDITION_VALUE0_0 {
                            v4AddrMask: &raw mut ipv4,
                        },
                    )
                }
                IpNet::V6(net) => {
                    ipv6.addr = net.network().octets();
                    ipv6.prefixLength = net.prefix_len();
                    (
                        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                        FWP_V6_ADDR_MASK,
                        FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: &raw mut ipv6,
                        },
                    )
                }
            };
            let condition = |field, compare, ty, value| FWPM_FILTER_CONDITION0 {
                fieldKey: field,
                matchType: compare,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: ty,
                    Anonymous: value,
                },
            };
            let mut conditions = [
                condition(
                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    FWP_MATCH_EQUAL,
                    kind,
                    range,
                ),
                condition(
                    FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    FWP_MATCH_NOT_EQUAL,
                    FWP_UINT64,
                    FWP_CONDITION_VALUE0_0 {
                        uint64: &raw mut id,
                    },
                ),
                condition(
                    FWPM_CONDITION_FLAGS,
                    FWP_MATCH_FLAGS_NONE_SET,
                    FWP_UINT32,
                    FWP_CONDITION_VALUE0_0 {
                        uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                    },
                ),
                condition(
                    FWPM_CONDITION_ALE_APP_ID,
                    FWP_MATCH_NOT_EQUAL,
                    FWP_BYTE_BLOB_TYPE,
                    FWP_CONDITION_VALUE0_0 { byteBlob: app.0 },
                ),
            ];
            let filter = FWPM_FILTER0 {
                filterKey: key(name, i + 1),
                displayData: display,
                flags: FWPM_FILTER_FLAG_PERSISTENT,
                layerKey: layer_key_ip,
                subLayerKey: layer_key,
                numFilterConditions: conditions.len() as u32,
                filterCondition: conditions.as_mut_ptr(),
                action: FWPM_ACTION0 {
                    r#type: FWP_ACTION_BLOCK,
                    ..Default::default()
                },
                ..Default::default()
            };
            unsafe {
                check(FwpmFilterAdd0(self.0, &filter, null_mut(), null_mut()))
                    .context("Install the managed exit filter")?;
            }
        }
        Ok(())
    }
}

pub fn restore(name: &str) -> Result<BTreeSet<IpNet>> {
    let ranges = Engine::open()?.read(name)?;
    if !ranges.is_empty() {
        // A new Wintun adapter may have a different LUID after a restart.
        apply(name, &ranges)?;
    }
    Ok(ranges)
}

pub fn apply(name: &str, ranges: &BTreeSet<IpNet>) -> Result<()> {
    let engine = Engine::open()?;
    unsafe {
        check(FwpmTransactionBegin0(engine.0, 0))?;
    }
    if let Err(err) = engine.replace(name, ranges) {
        unsafe {
            FwpmTransactionAbort0(engine.0);
        }
        return Err(err);
    }
    unsafe {
        check(FwpmTransactionCommit0(engine.0))?;
    }
    Ok(())
}
