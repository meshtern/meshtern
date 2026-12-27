package com.meshtern.android

import org.junit.Assert.*
import org.junit.Test

class StatusTest {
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
