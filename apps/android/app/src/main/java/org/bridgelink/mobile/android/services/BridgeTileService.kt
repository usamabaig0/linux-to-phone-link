package org.bridgelink.mobile.android.services

import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import org.bridgelink.mobile.android.R
import org.bridgelink.mobile.android.ui.MainActivity

/**
 * Quick Settings tile showing Link to Linux connection state and triggering reconnect or opening the app.
 */
class BridgeTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        if (BridgeCompanionService.lastConnectedState) {
            val intent = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startActivityAndCollapse(
                    android.app.PendingIntent.getActivity(
                        this,
                        1,
                        intent,
                        android.app.PendingIntent.FLAG_IMMUTABLE or android.app.PendingIntent.FLAG_UPDATE_CURRENT,
                    ),
                )
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
        } else {
            val reconnect = Intent(this, BridgeCompanionService::class.java).apply {
                action = BridgeCompanionService.ACTION_RECONNECT
            }
            startForegroundService(reconnect)
            refreshTile()
        }
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val connected = BridgeCompanionService.lastConnectedState
        tile.state = if (connected) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = getString(R.string.tile_label)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (connected) {
                BridgeCompanionService.lastPeerName.ifBlank { "Connected" }
            } else {
                "Tap to connect"
            }
        }
        tile.updateTile()
    }
}
