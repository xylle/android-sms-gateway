package me.capcom.smsgateway.modules.localserver

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import android.util.Base64
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.ktor.server.application.call
import io.ktor.server.engine.applicationEngineEnvironment
import io.ktor.server.engine.embeddedServer
import io.ktor.server.engine.sslConnector
import io.ktor.server.netty.Netty
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import kotlinx.coroutines.runBlocking
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.InetAddress
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.TimeUnit
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import javax.security.auth.x500.X500Principal

/**
 * Proof of concept: EC P-256 certificates for the local server, without any
 * extra dependency: generated on the device, or imported from PEM files.
 */
@RunWith(AndroidJUnit4::class)
class LocalServerEcTlsTest {
    @Before
    @After
    fun cleanUp() {
        androidKeyStore().deleteEntry(ALIAS)
    }

    /** RSA key in AndroidKeyStore, parameters exactly as suggested in the PR. */
    @Test
    fun a_androidKeyStoreRsaAsSuggested() {
        val spec = KeyGenParameterSpec.Builder(
            ALIAS, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
            .setKeySize(2048)
            .setCertificateSubject(X500Principal("CN=localhost, O=AndroidServer"))
            .setCertificateSerialNumber(BigInteger.valueOf(System.currentTimeMillis()))
            .setCertificateNotBefore(Calendar.getInstance().time)
            .setCertificateNotAfter(Calendar.getInstance().apply { add(Calendar.YEAR, 5) }.time)
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, ANDROID_KEY_STORE)
            .apply { initialize(spec) }
            .generateKeyPair()

        val keyStore = androidKeyStore()
        val certificate = keyStore.getCertificate(ALIAS) as X509Certificate
        Log.i(TAG, "RSA as suggested: SAN=${certificate.subjectAlternativeNames}")
        // no SAN in this certificate: hostname check disabled to test the TLS part alone
        assertHttpsWorks("rsa-as-suggested", keyStore, certificate, checkHostname = false)
    }

    /** EC key in AndroidKeyStore, self-signed certificate rebuilt with a SAN. */
    @Test
    fun b_androidKeyStoreEc() {
        val spec = KeyGenParameterSpec.Builder(
            ALIAS, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec(CURVE))
            .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256)
            .build()
        val keyPair = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEY_STORE)
            .apply { initialize(spec) }
            .generateKeyPair()

        val certificate = selfSigned(keyPair)
        val keyStore = androidKeyStore()
        keyStore.setKeyEntry(ALIAS, keyPair.private, null, arrayOf(certificate))
        assertEquals(certificate, keyStore.getCertificate(ALIAS))

        assertHttpsWorks("androidkeystore-ec", keyStore, certificate)
    }

    /** EC key generated in memory, stored in a PKCS12 key store. */
    @Test
    fun c_softwareEc() {
        val keyPair = KeyPairGenerator.getInstance("EC")
            .apply { initialize(ECGenParameterSpec(CURVE)) }
            .generateKeyPair()
        val certificate = selfSigned(keyPair)

        assertHttpsWorks("software-ec", pkcs12(keyPair.private, arrayOf(certificate)), certificate)
    }

    /** privkey.pem (PKCS#8, certbot) and fullchain.pem made on another machine. */
    @Test
    fun d_importedPkcs8() {
        val key = parsePrivateKey(asset("privkey-pkcs8.pem"))
        val chain = parseCertificates(asset("fullchain.pem"))

        assertHttpsWorks(
            "imported-pkcs8", pkcs12(key, chain),
            parseCertificates(asset("root.pem")).single(), DNS_NAME
        )
    }

    /** Same key as SEC1, "BEGIN EC PRIVATE KEY". */
    @Test
    fun e_importedSec1() {
        val key = parsePrivateKey(asset("privkey-sec1.pem"))
        val chain = parseCertificates(asset("fullchain.pem"))

        assertHttpsWorks(
            "imported-sec1", pkcs12(key, chain),
            parseCertificates(asset("root.pem")).single(), DNS_NAME
        )
    }

    /** Imported key moved into AndroidKeyStore. */
    @Test
    fun f_importedIntoAndroidKeyStore() {
        val key = parsePrivateKey(asset("privkey-pkcs8.pem"))
        val chain = parseCertificates(asset("fullchain.pem"))
        val keyStore = androidKeyStore()
        keyStore.setEntry(
            ALIAS,
            KeyStore.PrivateKeyEntry(key, chain),
            KeyProtection.Builder(KeyProperties.PURPOSE_SIGN)
                .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256)
                .build()
        )

        assertHttpsWorks(
            "imported-androidkeystore", keyStore,
            parseCertificates(asset("root.pem")).single(), DNS_NAME
        )
    }

    private fun assertHttpsWorks(
        label: String,
        keyStore: KeyStore,
        trusted: Certificate,
        hostName: String = HOST,
        checkHostname: Boolean = true,
    ) {
        val server = embeddedServer(Netty, applicationEngineEnvironment {
            sslConnector(
                keyStore = keyStore,
                keyAlias = ALIAS,
                keyStorePassword = { PASSWORD.toCharArray() },
                privateKeyPassword = { PASSWORD.toCharArray() },
            ) {
                host = HOST
                port = 0
            }
            module {
                routing { get("/") { call.respondText("pong") } }
            }
        })
        var client: OkHttpClient? = null
        try {
            server.start(wait = false)
            client = clientTrusting(trusted, checkHostname)
            val port = runBlocking { server.resolvedConnectors() }.first().port
            client.newCall(Request.Builder().url("https://$hostName:$port/").build())
                .execute()
                .use { response ->
                    assertEquals(200, response.code)
                    assertEquals("pong", response.body?.string())
                    Log.i(
                        TAG,
                        "API ${Build.VERSION.SDK_INT} $label: OK ${response.handshake?.tlsVersion?.javaName} ${response.handshake?.cipherSuite}"
                    )
                }
        } catch (e: Throwable) {
            Log.e(TAG, "API ${Build.VERSION.SDK_INT} $label: FAILED", e)
            throw e
        } finally {
            client?.connectionPool?.evictAll()
            server.stop(500, 2000)
        }
    }

    private fun clientTrusting(trusted: Certificate, checkHostname: Boolean): OkHttpClient {
        val trustStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("trusted", trusted)
        }
        val trustManager = TrustManagerFactory
            .getInstance(TrustManagerFactory.getDefaultAlgorithm())
            .apply { init(trustStore) }
            .trustManagers.filterIsInstance<X509TrustManager>().first()
        val sslContext = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(trustManager), null)
        }
        return OkHttpClient.Builder()
            .sslSocketFactory(sslContext.socketFactory, trustManager)
            .dns(object : Dns {
                override fun lookup(hostname: String) = listOf(InetAddress.getByName(HOST))
            })
            .connectTimeout(60, TimeUnit.SECONDS)
            .readTimeout(60, TimeUnit.SECONDS)
            .apply { if (!checkHostname) hostnameVerifier(HostnameVerifier { _, _ -> true }) }
            .build()
    }

    private fun androidKeyStore() = KeyStore.getInstance(ANDROID_KEY_STORE).apply { load(null) }

    private fun pkcs12(key: PrivateKey, chain: Array<X509Certificate>) =
        KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setKeyEntry(ALIAS, key, PASSWORD.toCharArray(), chain)
        }

    private fun asset(name: String) =
        InstrumentationRegistry.getInstrumentation().context.assets
            .open("tls/$name").use { it.readBytes() }

    private fun parseCertificates(pem: ByteArray): Array<X509Certificate> =
        CertificateFactory.getInstance("X.509")
            .generateCertificates(pem.inputStream())
            .map { it as X509Certificate }
            .toTypedArray()

    private fun parsePrivateKey(pem: ByteArray): PrivateKey {
        val text = String(pem, Charsets.US_ASCII)
        val body = text.substringAfter("PRIVATE KEY-----").substringBefore("-----END")
        val der = Base64.decode(body, Base64.DEFAULT)
        val pkcs8 = if ("BEGIN EC PRIVATE KEY" in text) {
            seq(integer(BigInteger.ZERO), seq(oid(EC_PUBLIC_KEY), oid(P256)), tlv(0x04, der))
        } else {
            der
        }
        return KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8))
    }

    // Minimal DER writer: just enough for a self-signed certificate with a SAN

    private fun selfSigned(keyPair: KeyPair): X509Certificate {
        val now = System.currentTimeMillis()
        val algorithm = seq(oid(ECDSA_WITH_SHA256))
        val name = seq(tlv(0x31, seq(oid(COMMON_NAME), tlv(0x0C, "SMSGate".toByteArray()))))
        val san = seq(tlv(0x87, InetAddress.getByName(HOST).address))
        val tbs = seq(
            tlv(0xA0, integer(BigInteger.valueOf(2))),
            integer(BigInteger.valueOf(now)),
            algorithm,
            name,
            seq(
                utcTime(now - TimeUnit.DAYS.toMillis(1)),
                utcTime(now + TimeUnit.DAYS.toMillis(365)),
            ),
            name,
            keyPair.public.encoded,
            tlv(0xA3, seq(seq(oid(SUBJECT_ALT_NAME), tlv(0x04, san)))),
        )
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(keyPair.private)
            update(tbs)
            sign()
        }
        val der = seq(tbs, algorithm, tlv(0x03, byteArrayOf(0) + signature))
        return (CertificateFactory.getInstance("X.509")
            .generateCertificate(der.inputStream()) as X509Certificate)
            .also { it.verify(keyPair.public) }
    }

    private fun tlv(tag: Int, content: ByteArray): ByteArray = ByteArrayOutputStream().apply {
        write(tag)
        if (content.size < 0x80) {
            write(content.size)
        } else {
            val length = BigInteger.valueOf(content.size.toLong()).toByteArray()
                .dropWhile { it == 0.toByte() }.toByteArray()
            write(0x80 or length.size)
            write(length)
        }
        write(content)
    }.toByteArray()

    private fun seq(vararg parts: ByteArray) = tlv(0x30, parts.fold(ByteArray(0)) { a, b -> a + b })
    private fun integer(value: BigInteger) = tlv(0x02, value.toByteArray())
    private fun oid(hex: String) =
        tlv(0x06, hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray())

    private fun utcTime(time: Long) = tlv(
        0x17,
        SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US)
            .apply { timeZone = TimeZone.getTimeZone("UTC") }
            .format(Date(time)).toByteArray()
    )

    private companion object {
        const val TAG = "LocalServerEcTlsTest"
        const val ANDROID_KEY_STORE = "AndroidKeyStore"
        const val ALIAS = "localserver-tls-test"
        const val PASSWORD = "test-only"
        const val HOST = "127.0.0.1"
        const val DNS_NAME = "sms.example.test"
        const val CURVE = "secp256r1"
        const val COMMON_NAME = "550403"
        const val SUBJECT_ALT_NAME = "551D11"
        const val ECDSA_WITH_SHA256 = "2A8648CE3D040302"
        const val EC_PUBLIC_KEY = "2A8648CE3D0201"
        const val P256 = "2A8648CE3D030107"
    }
}
