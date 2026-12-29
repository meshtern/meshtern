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
