package org.bridgelink.mobile.android.ui

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import org.bridgelink.mobile.android.services.BridgeCompanionService

/**
 * Handles Android `ACTION_SEND` share sheet targets (`text/plain`, `image/*`, `*/*`)
 * and forwards URLs, text, or shared file metadata to the active BridgeLink session.
 */
class ShareEntryActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (intent?.action == Intent.ACTION_SEND) {
            val sharedText = intent.getStringExtra(Intent.EXTRA_TEXT)
            val subject = intent.getStringExtra(Intent.EXTRA_SUBJECT) ?: ""
            val streamUri = readStreamUri(intent)

            val payloadText = when {
                !sharedText.isNullOrBlank() -> sharedText
                streamUri != null -> describeSharedStream(streamUri, intent.type ?: "*/*")
                else -> null
            }

            if (payloadText != null) {
                val svcIntent = Intent(this, BridgeCompanionService::class.java).apply {
                    action = BridgeCompanionService.ACTION_SHARE_TEXT
                    putExtra(BridgeCompanionService.EXTRA_TEXT, payloadText)
                    putExtra(BridgeCompanionService.EXTRA_TITLE, subject)
                }
                startForegroundService(svcIntent)
                Toast.makeText(this, "Sent to BridgeLink", Toast.LENGTH_SHORT).show()
            } else {
                Toast.makeText(this, "Nothing shareable found", Toast.LENGTH_SHORT).show()
            }
        }
        finish()
    }

    private fun readStreamUri(intent: Intent): Uri? {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(Intent.EXTRA_STREAM)
        }
    }

    private fun describeSharedStream(uri: Uri, mimeType: String): String {
        var displayName = uri.lastPathSegment ?: "shared_file"
        var sizeBytes = -1L
        try {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val nameIdx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val sizeIdx = c.getColumnIndex(OpenableColumns.SIZE)
                    if (nameIdx >= 0 && !c.isNull(nameIdx)) displayName = c.getString(nameIdx)
                    if (sizeIdx >= 0 && !c.isNull(sizeIdx)) sizeBytes = c.getLong(sizeIdx)
                }
            }
        } catch (_: Exception) {
        }
        val sizePart = if (sizeBytes >= 0) "$sizeBytes bytes" else "unknown size"
        return "Shared file: $displayName ($mimeType, $sizePart)"
    }
}
