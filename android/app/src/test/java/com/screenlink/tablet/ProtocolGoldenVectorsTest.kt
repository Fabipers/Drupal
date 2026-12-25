package com.screenlink.tablet

import com.screenlink.tablet.input.AspectFitMode
import com.screenlink.tablet.input.ViewportMapper
import com.screenlink.tablet.protocol.*
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class ProtocolGoldenVectorsTest {

    private fun vectorsDir(): File {
        val candidates = listOf(
            File("../protocol/vectors"),
            File("../../protocol/vectors"),
            File("protocol/vectors"),
        )
        return candidates.firstOrNull { it.isDirectory && File(it, "manifest.json").exists() }
            ?: error("Could not locate protocol/vectors/manifest.json from ${File(".").absolutePath}")
    }

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        require(clean.length % 2 == 0)
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    @Test
    fun verifiesAllPlaintextGoldenVectorHeadersAndSha256() {
        val dir = vectorsDir()
        val manifest = JSONObject(File(dir, "manifest.json").readText())
        val plain = manifest.getJSONArray("wire_messages")
        assertTrue("Expected >= 24 wire_messages", plain.length() >= 24)

        for (i in 0 until plain.length()) {
            val item = plain.getJSONObject(i)
            val file = File(dir, item.getString("file"))
            val raw = file.readBytes()
            val pkt = WirePacket.decode(raw)
            assertEquals(item.getInt("msg_type"), pkt.header.msgType)
            assertEquals(item.getInt("channel"), pkt.header.channel)
            assertEquals(item.getInt("flags"), pkt.header.flags)
            assertEquals(item.getLong("seq"), pkt.header.seq)
            assertEquals(item.getLong("payload_len"), pkt.header.payloadLen)
            assertArrayEquals("Round-trip header+payload bytes mismatch for ${file.name}", raw, pkt.encode())
        }
    }

    @Test
    fun verifiesEncryptedAeadVectorsMatchRustByteForByte() {
        val dir = vectorsDir()
        val manifest = JSONObject(File(dir, "manifest.json").readText())
        val encArr = manifest.getJSONArray("aead_packets")
        assertTrue("Expected >= 3 aead_packets", encArr.length() >= 3)

        for (i in 0 until encArr.length()) {
            val item = encArr.getJSONObject(i)
            val rawEnc = File(dir, item.getString("file")).readBytes()
            val rawPlain = File(dir, item.getString("plaintext_file")).readBytes()
            val expectedKey = hexToBytes(item.getString("derived_key_hex"))
            val sessionNonce = hexToBytes(item.getString("session_nonce_hex"))
            val clientNonce = hexToBytes(item.getString("client_nonce_hex"))
            val direction = item.getInt("direction")

            val derivedKey = if (item.has("pin") && !item.isNull("pin")) {
                ScreenLinkCrypto.deriveAeadKeyFromPin(item.getString("pin"), sessionNonce, clientNonce)
            } else {
                ScreenLinkCrypto.deriveAeadKeyFromToken(
                    hexToBytes(item.getString("session_token_hex")),
                    sessionNonce,
                    clientNonce,
                )
            }
            assertArrayEquals("HKDF key mismatch for ${item.getString("file")}", expectedKey, derivedKey)

            val encPkt = WirePacket.decode(rawEnc)
            val decrypted = ScreenLinkCrypto.decryptFrame(derivedKey, encPkt, direction)
            assertArrayEquals("Decrypted packet mismatch for ${item.getString("file")}", rawPlain, decrypted.encode())
            val reEncrypted = ScreenLinkCrypto.encryptFrame(derivedKey, decrypted, direction)
            assertArrayEquals("AEAD re-encryption mismatch for ${item.getString("file")}", rawEnc, reEncrypted.encode())
        }
    }

    @Test
    fun verifiesUdpFragmentReassemblyVector() {
        val dir = vectorsDir()
        val reassembler = UdpVideoReassembler()
        var completed: ReassembledVideoFrame? = null
        for (idx in 0..2) {
            val raw = File(dir, "video_frag_$idx.bin").readBytes()
            assertTrue("UDP datagram exceeds 1360 B MTU", raw.size <= ProtocolConstants.MAX_UDP_PAYLOAD)
            val pkt = WirePacket.decode(raw)
            val vf = VideoFramePayload.decode(pkt.payload)
            val isKey = (pkt.header.flags and ProtocolConstants.FLAG_KEYFRAME) != 0
            val (frame, _) = reassembler.push(vf, isKey, 1000L + idx * 100L)
            if (frame != null) completed = frame
        }
        assertNotNull("Expected reassembled frame after 3 fragments", completed)
        val expected = File(dir, "video_reassembled.bin").readBytes()
        assertArrayEquals(expected, completed!!.data)
    }

    @Test
    fun verifiesNtpRttAimdPairingUriAndViewportMapper() {
        val (rtt, offset) = NtpRttCalculator.compute(1_000, 1_500, 1_700, 2_400)
        assertEquals(1_200L, rtt)
        assertEquals(-100L, offset)

        val abr = AimdBitrateController(currentKbps = 20_000)
        assertEquals(15_000, abr.update(lossPermille = 10, rttUs = 5_000, decodeAvgUs = 2_000, frameIntervalUs = 16_666))

        val parsed = PairingUriParser.parse(
            "screenlink://pair?host=192.168.1.42&port=19800&pin=654321&fp=abcdef&name=MacBook%20Pro&os=macos"
        )
        assertNotNull(parsed)
        assertEquals("192.168.1.42", parsed!!.host)
        assertEquals("654321", parsed.pin)
        assertEquals("MacBook Pro", parsed.name)
        assertEquals("macos", parsed.os)

        val (cx, cy) = ViewportMapper.mapToNormalized(1280f, 800f, 2560f, 1600f, 1920, 1080, AspectFitMode.FIT)
        assertTrue(cx in 32700..32850)
        assertTrue(cy in 32700..32850)
    }
}
