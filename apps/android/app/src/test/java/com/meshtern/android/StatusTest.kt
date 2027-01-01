package com.meshtern.android

import org.junit.Assert.*
import org.junit.Test

class StatusTest {
    @Test fun acceptsConsoleLinksWithAnOptionalControlAddress() {
        val link = "meshtern://connect?server=https%3A%2F%2Fvpn.example%3A3001"
        assertEquals(ConnectionLink("https://vpn.example:3001", ""), parseConnectionLink(link))
        assertEquals(ConnectionLink("https://vpn.example:3001", "https://control.example"),
            parseConnectionLink("$link&grpc=https%3A%2F%2Fcontrol.example"))
        assertNull(parseConnectionLink("meshtern://other?server=https://vpn.example"))
        assertNull(parseConnectionLink("meshtern://connect?server=http://vpn.example"))
        assertNull(parseConnectionLink("$link&server=https://other.example"))
        assertNull(parseConnectionLink("$link&ca=bad"))
        assertNull(parseConnectionLink("$link%"))
    }

    @Test fun offersSsoForEnabledProvidersAndMembersRequiredToUseIt() {
        val password = Status.from(decodeReply("""{"state":"password","captcha_required":true}"""))
        assertFalse(password.canStartSso(null))
        assertTrue(password.canStartSso("SSO_REQUIRED"))
        assertTrue(password.captchaRequired)
        val enabled = Status.from(decodeReply("""{"state":"password","oidc_enabled":true}"""))
        assertTrue(enabled.canStartSso(null))
        val sso = Status.from(decodeReply("""{"state":"sso","organization":"Acme"}"""))
        assertFalse(sso.canStartSso("SSO_REQUIRED"))
        assertEquals("Acme", sso.organization)
        assertFalse(sso.captchaRequired)
        val choose = Status.from(decodeReply("""{"state":"choose","networks":[{"id":"n","name":"Ops"}]}"""))
        assertFalse(choose.canStartSso(null))
        assertEquals("n", choose.networks.single().id)
    }

    @Test fun launchesSsoOnlyOnceAndClearsBothCodesOnCancelOrCompletion() {
        val form = SsoForm()
        form.authorizationUrl = "https://id.example.org/authorize?state=one"
        assertEquals("https://id.example.org/authorize?state=one", form.takeUrl())
        assertNull(form.takeUrl())
        assertFalse(form.canSubmit)
        form.code = "authorization"
        assertTrue(form.canSubmit)
        form.mfa = "123"
        assertFalse(form.canSubmit)
        form.mfa = "012345"
        assertTrue(form.canSubmit)
        form.clear()
        assertFalse(form.canSubmit)
        assertTrue(form.code.isEmpty() && form.mfa.isEmpty())
        form.authorizationUrl = "https://id.example.org/authorize?state=two"
        form.clear()
        assertNull(form.takeUrl())
    }

    @Test fun distinguishesPendingEnrollmentFromRunningNetworks() {
        val choice = Status.from(decodeReply("""{
            "state":"choose","networks":[{"id":"n","name":"Ops"}],"pending":"n"
        }"""))
        assertEquals("Ops", choice.networks.single { it.id == choice.pending }.name)
        assertFalse(choice.running)
        val active = Status.from(decodeReply("""{
            "state":"active","networks":[{"id":"n","address":"10.42.0.3"}],
            "address":"10.42.0.3","running":false
        }"""))
        assertTrue(active.networks.isEmpty())
        assertNull(active.vpn)
        assertEquals("10.42.0.3", active.address)
    }

    @Test fun distinguishesNetworkChoicesFromRoutesAndPreservesTransportDetails() {
        val status = Status.from(decodeReply("""{
            "state":"active","network_id":"a","network_name":"Lab",
            "available_networks":[{"id":"a","name":"Lab"},{"id":"b","name":"Office"}],
            "services":[
                {"id":"1","kind":"device","name":"NAS","address":"10.0.0.1","active":true,"mandatory":false,
                 "path":"direct","direct_kind":"lan","transport":"udp","latency_ms":0},
                {"id":"2","kind":"device","name":"Git","address":"10.0.0.2","active":true,"mandatory":false,
                 "path":"direct","direct_kind":"public","transport":"tcp","latency_ms":15},
                {"id":"3","kind":"device","name":"App","address":"10.0.0.3","active":true,"mandatory":false,
                 "path":"relay","direct_kind":null,"transport":"wss","latency_ms":24}
            ]
        }"""))
        assertTrue(status.networks.isEmpty())
        assertTrue(status.canSwitchNetwork)
        assertFalse(status.copy(locked = true).canSwitchNetwork)
        assertFalse(status.copy(availableNetworks = status.availableNetworks.take(1)).canSwitchNetwork)
        assertEquals("a", status.networkId)
        assertEquals(NetworkChoice("b", "Office"), status.availableNetworks.last())
        assertEquals(listOf("lan", "public", null), status.services.map { it.directKind })
        assertEquals(listOf("udp", "tcp", "wss"), status.services.map { it.transport })
        assertEquals(listOf(0L, 15L, 24L), status.services.map { it.latency })
    }

    @Test fun networkMenuDistinguishesAnUnavailableListFromOnlyTheCurrentNetwork() {
        val restored = Status.from(decodeReply("""{
            "state":"active","network_id":"a","network_name":"Lab","running":false,"available_networks":[]
        }"""))
        assertTrue(restored.canOpenNetworks)
        assertFalse(restored.canSwitchNetwork)
        assertEquals(R.string.connect_to_list_networks, restored.networkMenuHint)
        val waiting = restored.copy(running = true, online = true)
        assertEquals(R.string.network_list_unavailable, waiting.networkMenuHint)
        val single = Status.from(decodeReply("""{
            "state":"active","network_id":"a","network_name":"研发网络",
            "available_networks":[{"id":"a","name":"研发网络"}]
        }"""))
        assertEquals("研发网络", single.availableNetworks.single().name)
        assertTrue(single.canOpenNetworks)
        assertEquals(R.string.no_other_networks, single.networkMenuHint)
        assertFalse(single.canSwitchTo("a", single))
        val reassigned = single.copy(availableNetworks = listOf(NetworkChoice("b", "Office")))
        assertNull(reassigned.networkMenuHint)
        assertTrue(reassigned.canSwitchTo("b", reassigned))
    }

    @Test fun networkSwitchRequiresTheSameAccountAndANewAuthorizedTargetAtDispatch() {
        val shown = Status.from(decodeReply("""{
            "state":"active","network_id":"a","organization":"Acme","login":"member",
            "available_networks":[{"id":"a","name":"Lab"},{"id":"b","name":"Office"},{"id":"c","name":"Other"}]
        }"""))
        assertTrue(shown.canSwitchTo("b", shown))
        assertFalse(shown.canSwitchTo("a", shown))
        assertFalse(shown.canSwitchTo("", shown))
        assertFalse(shown.canSwitchTo("unknown", shown))
        for (latest in listOf(
            shown.copy(state = "signed_out"), shown.copy(login = "another"), shown.copy(organization = "Other"),
            shown.copy(networkId = "c"), shown.copy(networkId = ""), shown.copy(locked = true),
            shown.copy(availableNetworks = shown.availableNetworks.filterNot { it.id == "b" })
        )) assertFalse(latest.canSwitchTo("b", shown))
        val online = shown.copy(running = true, online = true)
        assertTrue(online.copy(address = "10.0.0.1").canSwitchTo("b", online))
        assertFalse(online.canSwitchTo("b", shown))
        val offline = online.copy(online = false)
        assertFalse(offline.canOpenNetworks)
        assertFalse(offline.canSwitchTo("b", online))
        assertFalse(online.canSwitchTo("b", offline))
        assertFalse(online.copy(locked = true).canOpenNetworks)
    }

    @Test fun invalidNetworkIdsNeverBecomeSwitchTargets() {
        val repeated = Status.from(decodeReply("""{
            "state":"active","network_id":"a",
            "available_networks":[{"id":"a","name":"Lab"},{"id":"a","name":"Old name"}]
        }"""))
        assertEquals("Lab", repeated.availableNetworks.single().name)
        assertEquals(R.string.no_other_networks, repeated.networkMenuHint)
        for (invalid in listOf("null", "42", "{}", """{"id":" ","name":"Bad"}""", """{"id":null,"name":"Bad"}""")) {
            val status = Status.from(decodeReply("""{
                "state":"active","network_id":"a","running":true,"control_online":true,
                "available_networks":[{"id":"a","name":"Lab"},$invalid]
            }"""))
            assertEquals(R.string.network_list_unavailable, status.networkMenuHint)
            assertFalse(status.canSwitchNetwork)
        }
    }

    @Test fun connectionTracksTheTunnelAndControlSessionWithoutTreatingDeniedPacketsAsAFault() {
        val stopped = Status.from(decodeReply("""{
            "state":"active","running":false,"connected":false,"control_online":false,
            "denied":42,"error":"control_unavailable"
        }"""))
        assertEquals(R.string.disconnected, stopped.connectionLabel)
        assertNull(stopped.connectionHint)
        val starting = stopped.copy(running = true, lastError = null)
        assertEquals(R.string.connecting, starting.connectionLabel)
        assertNull(starting.connectionHint)
        assertEquals(R.string.connecting, starting.copy(online = true).connectionLabel)
        val online = starting.copy(connected = true, online = true)
        assertEquals(R.string.connected, online.connectionLabel)
        assertNull(online.connectionHint)
        assertEquals(R.string.reconnecting, online.copy(online = false).connectionLabel)
        val retry = starting.copy(lastError = "control_unavailable")
        assertEquals(R.string.reconnecting, retry.connectionLabel)
        assertEquals(R.string.control_unreachable, retry.connectionHint)
        val failed = online.copy(lastError = "network_installation_failed")
        assertEquals(R.string.connection_failed, failed.connectionLabel)
        assertEquals(R.string.vpn_config, failed.connectionHint)
        assertEquals(R.string.connection_hint, online.copy(lastError = "unexpected_code").connectionHint)
        assertEquals(R.string.disabled_device, online.copy(lastError = "device_disabled").connectionHint)
        val revoked = online.copy(lastError = "device_revoked")
        assertEquals(R.string.revoked, revoked.connectionHint)
        assertEquals(R.string.protected_revoked, revoked.copy(locked = true).connectionHint)
    }

    @Test fun deviceRenameKeepsTheResourceIdentityAndOriginalDnsName() {
        val status = Status.from(decodeReply("""{
            "state":"active","network_name":"Office","services":[
                {"id":"a","kind":"device","name":"Lab","address":"10.2.0.1/32","active":true,
                 "mandatory":false,"path":"direct","names":["lab.mesh"],"services":[{"protocol":"tcp","port":22}]}
            ]
        }"""))
        val before = status.services.single()
        val after = status.copy(services = listOf(before.copy(name = "研发工作站")))
        val target = after.matchingTargets("工作站").values.single().single()
        assertEquals(before.identity, target.primary.identity)
        assertEquals("Office", after.network)
        assertEquals("研发工作站", target.primary.name)
        assertEquals(before.address, target.primary.address)
        assertEquals(listOf("lab.mesh"), target.names)
        assertEquals(before.ports, target.ports)
        assertEquals(after.targetGroups, after.matchingTargets("lab.mesh"))
        assertTrue(after.matchingTargets("研发工作站.mesh").isEmpty())
    }

    @Test fun groupsGrantedTargetsWithoutInferringOwnershipOrRelayNames() {
        val status = Status.from(decodeReply("""{
            "state":"active","services":[
                {"id":"lan","kind":"subnet","name":"Lab","address":"10.0.0.0/8","active":true,"mandatory":false,
                 "path":"relay","relay_name":"Tokyo"},
                {"id":"old","kind":"device","name":"NAS","address":"10.2.0.1","active":true,"mandatory":false,"path":"relay"},
                {"id":"dns","kind":"dns","name":"Resolver","address":"10.2.0.2","active":true,"mandatory":false,"path":"direct"},
                {"id":"mine","kind":"device","name":"NAS","address":"10.2.0.3","active":true,"mandatory":false,
                 "path":"direct","same_owner":true,"relay_name":null},
                {"id":"peer","kind":"device","name":"PC","address":"10.2.0.4","active":true,"mandatory":false,
                 "path":"unavailable","same_owner":false}
            ]
        }"""))
        assertEquals(listOf(TargetGroup.MY_DEVICES, TargetGroup.OTHER_DEVICES, TargetGroup.SUBNET_ROUTES),
            status.targetGroups.keys.toList())
        assertEquals(listOf("mine", "old", "peer", "lan"), status.targetGroups.values.flatten().map { it.id })
        assertEquals("Tokyo", status.services.first().relayName)
        assertNull(status.services[1].relayName)
        assertNull(status.services[3].relayName)
    }

    @Test fun hidesOnlyCanonicalDnsNamesAndKeepsAliasesAcrossGrants() {
        val uuid = "54da2ad0-ccab-43f0-93aa-bacd0c0b1234"
        val canonical = "$uuid.89ab1234-fac0-4acc-8043-111122223333.mesh"
        val status = Status.from(decodeReply("""{
            "state":"active","services":[
                {"id":"a","kind":"device","name":"PLC","address":"10.2.0.1","active":true,"mandatory":false,
                 "path":"direct","names":["$canonical","plc110.mesh"]},
                {"id":"a","kind":"device","name":"PLC","address":"10.2.0.1","active":true,"mandatory":false,
                 "path":"relay","names":["${canonical.uppercase()}","plc110.mesh","line.example","$uuid.lab.mesh"]},
                {"id":"b","kind":"device","name":"PC","address":"10.2.0.2","active":true,"mandatory":false,
                 "path":"direct","names":["$canonical"]}
            ]
        }"""))
        val targets = status.targetGroups.getValue(TargetGroup.OTHER_DEVICES)
        assertEquals(listOf("plc110.mesh", "line.example", "$uuid.lab.mesh"), targets.first().names)
        assertTrue(targets.last().names.isEmpty())
        assertTrue(status.matchingTargets(canonical).isEmpty())
        for (query in listOf("PLC110.MESH", "line.example")) {
            assertEquals(listOf(targets.first()), status.matchingTargets(query).values.single())
        }
    }

    @Test fun aggregatesAllPortsBeforeFilteringByAliasProtocolOrRange() {
        val status = Status.from(decodeReply("""{
            "state":"active","services":[
                {"id":"a","kind":"device","name":"Lab","address":"10.2.0.1/32","active":true,"mandatory":false,
                 "same_owner":true,"path":"unavailable","names":["lab.mesh"],
                 "services":[{"protocol":"tcp","port":22,"last":null}]},
                {"id":"a","kind":"device","name":"Lab","address":"10.2.0.1/32","active":true,"mandatory":false,
                 "same_owner":true,"path":"relay","relay_name":"Seoul","transport":"wss","latency_ms":24,
                 "names":["lab.mesh","files.mesh"],"services":[{"protocol":"tcp","port":443},
                 {"protocol":"udp","port":53},{"protocol":"tcp","port":8080,"last":8085}]},
                {"id":"b","kind":"device","name":"PC","address":"10.2.0.2","active":true,"mandatory":false,
                 "path":"direct","services":[{"protocol":"tcp","port":80}]}
            ]
        }"""))
        val target = status.targetGroups.getValue(TargetGroup.MY_DEVICES).single()
        assertEquals(listOf("lab.mesh", "files.mesh"), target.names)
        assertEquals("Seoul", target.primary.relayName)
        assertEquals(24L, target.primary.latency)
        assertEquals("TCP 22, 443 · UDP 53 +1", target.summary)
        assertEquals(listOf("TCP 22", "TCP 443", "UDP 53", "TCP 8080–8085"), target.ports.map { it.label })
        for (query in listOf("LAB", " files.mesh ", "10.2.0.1", "22", "tcp 443", "UDP", "53", "8082")) {
            assertEquals(mapOf(TargetGroup.MY_DEVICES to listOf(target)), status.matchingTargets(query))
        }
        assertTrue(status.matchingTargets("8086").isEmpty())
        assertEquals(status.targetGroups, status.matchingTargets(" "))
    }

    @Test fun retainsIcmpZeroAndRangesAcrossDistinctGroupsResourcesAddressesAndNames() {
        val status = Status.from(decodeReply("""{
            "state":"active","services":[
                {"id":"a","kind":"subnet","name":"Lab","address":"10.0.0.0/8","active":true,"mandatory":false,
                 "path":"direct","services":[{"protocol":"icmp","port":0,"last":null}]},
                {"id":"a","kind":"subnet","name":"Lab","address":"10.0.0.0/8","active":true,"mandatory":false,
                 "path":"direct","services":[{"protocol":"icmp","port":0,"last":255}]}
            ]
        }"""))
        val subnet = status.services.first()
        val device = subnet.copy(kind = "device")
        val groups = status.copy(services = status.services + listOf(
            subnet.copy(id = "b"), subnet.copy(address = "10.0.0.0/16"), subnet.copy(name = "Office"),
            device, device.copy(sameOwner = true)
        )).targetGroups
        assertEquals(listOf(TargetGroup.MY_DEVICES, TargetGroup.OTHER_DEVICES, TargetGroup.SUBNET_ROUTES),
            groups.keys.toList())
        assertEquals(listOf(1, 1, 4), groups.values.map { it.size })
        val target = groups.getValue(TargetGroup.SUBNET_ROUTES).first()
        assertEquals(listOf("ICMP 0", "ICMP 0–255"), target.ports.map { it.label })
        assertEquals("ICMP 0, 0–255", target.summary)
        assertTrue(target.matches("icmp 0–255"))
        assertTrue(target.matches("128"))
    }

    @Test fun preservesProtectedRoutesAndDeduplicatesExitChoices() {
        val status = Status.from(decodeReply("""{
            "state":"active","sign_out_locked":true,"running":true,"connected":true,
            "control_online":true,"exit_control":"locked","selected_exit":null,
            "vpn":{"addresses":["10.42.0.3"],"routes":["0.0.0.0/0","::/0","192.0.2.53/32"],
                   "dns":["192.0.2.53"],"mtu":1280},
            "services":[
                {"id":"e","kind":"exit","name":"HQ","address":"0.0.0.0/0","active":true,"mandatory":false,"latency_ms":0,"path":"direct"},
                {"id":"e","kind":"exit","name":"HQ","address":"::/0","active":true,"mandatory":false,"latency_ms":null,"path":"unavailable"},
                {"id":"s","kind":"subnet","name":"Lab","address":"10.0.0.0/8","active":false,"mandatory":false,"latency_ms":31,"path":"relay"}
            ]
        }"""))
        assertTrue(status.locked && status.online && status.connected)
        assertEquals("HQ", status.exits.single().name)
        assertEquals("s", status.targetGroups.values.single().single().id)
        assertFalse(status.canSelectExit)
        assertNull(status.selectedExit)
        assertEquals(0L, status.services.first().latency)
        assertNull(status.services[1].latency)
        assertEquals("relay", status.services.last().path)
        assertEquals(
            VpnConfig(listOf("10.42.0.3"), listOf(Route("0.0.0.0", 0), Route("::", 0), Route("192.0.2.53", 32)),
                listOf("192.0.2.53"), 1280),
            status.vpn
        )
    }

    @Test fun mandatoryPrefixesCannotBeSelectedAsPersonalExits() {
        val status = Status.from(decodeReply("""{
            "state":"active","exit_control":"choose","exit_status":"managed","managed_unavailable":true,
            "services":[{"id":"e","kind":"exit","name":"Office","address":"203.0.113.0/24",
                         "active":true,"mandatory":true,"latency_ms":null,"path":"unavailable"}]
        }"""))
        assertTrue(status.exitBlocked)
        assertFalse(status.canSelectExit)
        assertTrue(status.exits.isEmpty())
    }

    @Test fun surfacesBridgeErrorWithoutPassingTheRestOfTheResponseToUi() {
        val failure = assertThrows(BridgeFailure::class.java) {
            decodeReply("""{"error_code":"SIGN_IN_FAILED","details":"sensitive"}""")
        }
        assertEquals("SIGN_IN_FAILED", failure.message)
    }
}
