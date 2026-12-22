/*
 * Copyright (c) 2024  Gaurav Ujjwal.
 *
 * SPDX-License-Identifier:  GPL-3.0-or-later
 *
 * See COPYING.txt for more details.
 */

package com.gaurav.avnc.util

import android.content.Context
import android.util.Log
import java.io.File
import java.security.MessageDigest
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.security.auth.x500.X500Principal

private const val TAG = "KnownHosts"

//-------------------- Known SSH Hosts ----------------------------
fun getKnownHostsFile(context: Context) = File(context.filesDir, "known-hosts")

fun forgetKnownHosts(context: Context): Boolean {
    return runCatching { getKnownHostsFile(context).delete() }
            .onFailure { Log.e(TAG, "Cannot forget known hosts", it) }
            .isSuccess
}

//------------------ Trusted certificates -------------------------
private fun bytesToHex(bytes: ByteArray): String {
    val chars = "0123456789abcdef"
    val result = StringBuilder(2 * bytes.size)
    for (b in bytes) {
        // convert to unsigned
        val v = b.toInt() and 0xff
        result.append(chars[v / 16])
        result.append(chars[v % 16])
    }
    return result.toString()
}

private fun getTrustedCertsDir(context: Context) = File(context.filesDir, "trusted_certs")

// A Type 33 RSA key carries no certificate chain. Bind the approved key to
// this endpoint, and include it when the user clears trusted certificates.
fun verifyAppleServerKey(context: Context, host: String, port: Int, der: ByteArray,
                         confirm: (fingerprint: String, changed: Boolean) -> Boolean): Boolean {
    val digest = MessageDigest.getInstance("SHA-256")
    val endpoint = bytesToHex(digest.digest("$host:$port".toByteArray()))
    val fingerprint = bytesToHex(digest.digest(der))
    val pin = File(getTrustedCertsDir(context), "apple-$endpoint")
    val known = runCatching { if (pin.exists()) pin.readText() else null }.getOrElse { return false }
    if (known == fingerprint) return true
    if (!confirm(fingerprint.chunked(4).joinToString(" "), known != null)) return false
    return runCatching {
        pin.parentFile?.mkdirs()
        pin.writeText(fingerprint)
    }.isSuccess
}

private fun getFileForTrustedCertificate(context: Context, certificate: Certificate): File {
    val certDigest = MessageDigest.getInstance("SHA1").digest(certificate.encoded)
    val certFileName = bytesToHex(certDigest)
    val certDir = getTrustedCertsDir(context)
    return File(certDir, certFileName)
}

/**
 * Adds given [certificate] to trusted list.
 */
fun trustCertificate(context: Context, certificate: Certificate) {
    runCatching {
        val certDir = getTrustedCertsDir(context)
        val certFile = getFileForTrustedCertificate(context, certificate)
        certDir.mkdirs()
        certFile.writeBytes(certificate.encoded)
    }.onFailure {
        Log.e(TAG, "Error trusting certificate", it)
    }
}

fun deleteTrustedCertificates(context: Context): Boolean {
    return runCatching { getTrustedCertsDir(context).deleteRecursively() }
            .onFailure { Log.e(TAG, "Cannot delete trusted", it) }
            .isSuccess
}

/**
 * Checks whether given [certificate] is trusted.
 */
fun isCertificateTrusted(context: Context, certificate: Certificate): Boolean {
    runCatching {
        val trustedFile = getFileForTrustedCertificate(context, certificate)
        if (!trustedFile.exists())
            return false

        // This should always succeed once file exists
        val certFactory = CertificateFactory.getInstance("X.509")
        val trustedCert = trustedFile.inputStream().use { certFactory.generateCertificate(it) }
        if (trustedCert.equals(certificate))
            return true
    }.onFailure {
        Log.w(TAG, "Error checking certificate", it)
    }
    return false
}

fun getUnknownCertificateMessage(certificate: X509Certificate): String {
    fun commonName(p: X500Principal) = p.name.split(',')  // Doesn't handle escaped comma
                                               .find { it.startsWith("CN=", true) }
                                               ?.drop(3) ?: "Unknown"

    val subject = commonName(certificate.subjectX500Principal)
    val issuer = commonName(certificate.issuerX500Principal)
    val fingerprint = MessageDigest.getInstance("SHA1").digest(certificate.encoded)
            .toHexString(HexFormat { upperCase = true; bytes { byteSeparator = " " } })

    return """
        Certificate received from server is not trusted. Someone might be impersonating the server.
        
        Subject: $subject
        Issuer: $issuer
        Fingerprint (SHA1): $fingerprint 
        
        Make sure you are connecting to right server. Click Continue to add this certificate to trusted list.
    """.trimIndent()
}
