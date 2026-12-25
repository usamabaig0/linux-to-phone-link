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
 * and forwards URLs, text, or shared file metadata to the active Link to Linux session.
 */
class ShareEntryActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (intent?.action == Intent.ACTION_SEND) {
            val sharedText = intent.getStringExtra(Intent.EXTRA_TEXT)
            val subject = intent.getStringExtra(Intent.EXTRA_SUBJECT) ?: ""
            val streamUri = readStreamUri(intent)

            when {
                !sharedText.isNullOrBlank() -> {
                    val svcIntent = Intent(this, BridgeCompanionService::class.java).apply {
                        action = BridgeCompanionService.ACTION_SHARE_TEXT
                        putExtra(BridgeCompanionService.EXTRA_TEXT, sharedText)
                        putExtra(BridgeCompanionService.EXTRA_TITLE, subject)
                    }
                    startForegroundService(svcIntent)
                    Toast.makeText(this, "Sent to Link to Linux", Toast.LENGTH_SHORT).show()
                }
                streamUri != null -> {
                    val (displayName, sizeBytes) = queryStreamMetadata(streamUri)
                    val mimeType = intent.type ?: "*/*"
                    val svcIntent = Intent(this, BridgeCompanionService::class.java).apply {
                        action = BridgeCompanionService.ACTION_SHARE_FILE_META
                        putExtra(BridgeCompanionService.EXTRA_FILENAME, displayName)
                        putExtra(BridgeCompanionService.EXTRA_MIME_TYPE, mimeType)
                        putExtra(BridgeCompanionService.EXTRA_TOTAL_BYTES, sizeBytes.coerceAtLeast(0L))
                    }
                    startForegroundService(svcIntent)
                    Toast.makeText(this, "Shared file info to Link to Linux", Toast.LENGTH_SHORT).show()
                }
                else -> {
                    Toast.makeText(this, "Nothing shareable found", Toast.LENGTH_SHORT).show()
                }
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

    private fun queryStreamMetadata(uri: Uri): Pair<String, Long> {
        var displayName = uri.lastPathSegment ?: "shared_file"
        var sizeBytes = 0L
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
        return displayName to sizeBytes
    }
}
