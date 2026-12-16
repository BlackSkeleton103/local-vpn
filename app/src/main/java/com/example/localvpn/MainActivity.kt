package com.example.localvpn

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer

object VpnStateManager {
    private val _isRunning = MutableStateFlow(false)
    val isRunning = _isRunning.asStateFlow()

    private val _packetsIntercepted = MutableStateFlow(0L)
    val packetsIntercepted = _packetsIntercepted.asStateFlow()

    private val _bytesTransferred = MutableStateFlow(0L)
    val bytesTransferred = _bytesTransferred.asStateFlow()

    private val _logs = MutableStateFlow<List<String>>(emptyList())
    val logs = _logs.asStateFlow()

    fun setRunning(running: Boolean) {
        _isRunning.value = running
        addLog(if (running) "Локальный VPN-туннель успешно запущен" else "VPN-туннель остановлен")
    }

    fun recordPacket(bytes: Int, protocol: String, destIp: String) {
        _packetsIntercepted.value += 1
        _bytesTransferred.value += bytes
        if (_packetsIntercepted.value % 5 == 0L || _logs.value.size < 10) {
            addLog("[$protocol] Пакет -> $destIp ($bytes байт)")
        }
    }

    fun addLog(message: String) {
        val current = _logs.value.toMutableList()
        val time = java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.getDefault())
            .format(java.util.Date())
        current.add(0, "[$time] $message")
        if (current.size > 50) current.removeLast()
        _logs.value = current
    }

    fun resetStats() {
        _packetsIntercepted.value = 0L
        _bytesTransferred.value = 0L
        _logs.value = emptyList()
    }
}

class LocalTunnelVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var tunnelJob: Job? = null

    companion object {
        const val ACTION_CONNECT = "com.example.localvpn.CONNECT"
        const val ACTION_DISCONNECT = "com.example.localvpn.DISCONNECT"
        private const val TAG = "LocalVpnService"
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return when (intent?.action) {
            ACTION_DISCONNECT -> {
                stopVpn()
                START_NOT_STICKY
            }
            else -> {
                startVpn()
                START_STICKY
            }
        }
    }

    private fun startVpn() {
        if (vpnInterface != null) return

        try {
            val builder = Builder()
                .setSession("LocalShield VPN")
                .setMtu(1500)
                .addAddress("10.0.0.2", 32)
                .addDnsServer("1.1.1.1")
                .addRoute("1.1.1.1", 32)
                .addRoute("8.8.8.8", 32)
                .addRoute("10.0.0.0", 24)

            try {
                builder.addDisallowedApplication(packageName)
            } catch (e: Exception) {
                Log.w(TAG, "Не удалось исключить пакет: ${e.message}")
            }

            vpnInterface = builder.establish()
            if (vpnInterface == null) {
                VpnStateManager.addLog("Ошибка: Не удалось создать TUN-интерфейс")
                stopSelf()
                return
            }

            VpnStateManager.resetStats()
            VpnStateManager.setRunning(true)

            tunnelJob = serviceScope.launch {
                runPacketLoop(vpnInterface!!)
            }

        } catch (e: Exception) {
            Log.e(TAG, "Ошибка запуска VPN", e)
            VpnStateManager.addLog("Критическая ошибка: ${e.localizedMessage}")
            stopVpn()
        }
    }

    private suspend fun runPacketLoop(tunFd: ParcelFileDescriptor) = withContext(Dispatchers.IO) {
        val inputStream = FileInputStream(tunFd.fileDescriptor)
        val outputStream = FileOutputStream(tunFd.fileDescriptor)
        val packet = ByteBuffer.allocate(32767)

        while (isActive && vpnInterface != null) {
            try {
                val length = inputStream.read(packet.array())
                if (length > 0) {
                    packet.limit(length)
                    parseIpHeader(packet, length)
                    packet.clear()
                } else {
                    delay(10)
                }
            } catch (e: Exception) {
                if (isActive) {
                    Log.e(TAG, "Ошибка чтения пакета: ${e.message}")
                }
                break
            }
        }
    }

    private fun parseIpHeader(buffer: ByteBuffer, length: Int) {
        if (length < 20) return
        val versionAndIhl = buffer.get(0).toInt()
        val version = (versionAndIhl shr 4) and 0x0F

        if (version == 4) {
            val protocolNum = buffer.get(9).toInt() and 0xFF
            val protocolName = when (protocolNum) {
                1 -> "ICMP"
                6 -> "TCP"
                17 -> "UDP/DNS"
                else -> "IP($protocolNum)"
            }

            val destIp = "${buffer.get(16).toInt() and 0xFF}." +
                    "${buffer.get(17).toInt() and 0xFF}." +
                    "${buffer.get(18).toInt() and 0xFF}." +
                    "${buffer.get(19).toInt() and 0xFF}"

            VpnStateManager.recordPacket(length, protocolName, destIp)
        }
    }

    private fun stopVpn() {
        tunnelJob?.cancel()
        try {
            vpnInterface?.close()
        } catch (e: Exception) {
            Log.e(TAG, "Ошибка закрытия TUN", e)
        }
        vpnInterface = null
        VpnStateManager.setRunning(false)
        stopSelf()
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        serviceScope.cancel()
        super.onDestroy()
    }
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = Color(0xFF0F172A)
                ) {
                    LocalVpnScreen()
                }
            }
        }
    }
}

@Composable
fun LocalVpnScreen() {
    val context = LocalContext.current
    val isRunning by VpnStateManager.isRunning.collectAsState()
    val packetsCount by VpnStateManager.packetsIntercepted.collectAsState()
    val bytesCount by VpnStateManager.bytesTransferred.collectAsState()
    val logs by VpnStateManager.logs.collectAsState()

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            val intent = Intent(context, LocalTunnelVpnService::class.java).apply {
                action = LocalTunnelVpnService.ACTION_CONNECT
            }
            context.startService(intent)
        } else {
            VpnStateManager.addLog("Пользователь отклонил разрешение VPN")
        }
    }

    val buttonColor by animateColorAsState(
        targetValue = if (isRunning) Color(0xFF10B981) else Color(0xFF3B82F6),
        label = "buttonColor"
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(20.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(top = 12.dp, bottom = 24.dp)
        ) {
            Icon(
                imageVector = Icons.Default.Shield,
                contentDescription = null,
                tint = Color(0xFF38BDF8),
                modifier = Modifier.size(32.dp)
            )
            Spacer(modifier = Modifier.width(10.dp))
            Text(
                text = "LocalShield VPN",
                fontSize = 24.sp,
                fontWeight = FontWeight.Bold,
                color = Color.White
            )
        }

        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .size(160.dp)
                .clip(CircleShape)
                .background(buttonColor.copy(alpha = 0.15f))
                .padding(16.dp)
        ) {
            Button(
                onClick = {
                    if (isRunning) {
                        val intent = Intent(context, LocalTunnelVpnService::class.java).apply {
                            action = LocalTunnelVpnService.ACTION_DISCONNECT
                        }
                        context.startService(intent)
                    } else {
                        val prepareIntent = VpnService.prepare(context)
                        if (prepareIntent != null) {
                            vpnPermissionLauncher.launch(prepareIntent)
                        } else {
                            val intent = Intent(context, LocalTunnelVpnService::class.java).apply {
                                action = LocalTunnelVpnService.ACTION_CONNECT
                            }
                            context.startService(intent)
                        }
                    }
                },
                shape = CircleShape,
                colors = ButtonDefaults.buttonColors(containerColor = buttonColor),
                modifier = Modifier.fillMaxSize()
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Icon(
                        imageVector = if (isRunning) Icons.Default.Lock else Icons.Default.Security,
                        contentDescription = null,
                        modifier = Modifier.size(36.dp),
                        tint = Color.White
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = if (isRunning) "АКТИВЕН" else "ВКЛЮЧИТЬ",
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.sp,
                        color = Color.White
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(24.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            StatCard(
                title = "Пакетов",
                value = packetsCount.toString(),
                modifier = Modifier.weight(1f)
            )
            StatCard(
                title = "Трафик",
                value = "${bytesCount / 1024} КБ",
                modifier = Modifier.weight(1f)
            )
        }

        Spacer(modifier = Modifier.height(20.dp))

        Text(
            text = "Журнал локального туннеля (10.0.0.2)",
            color = Color(0xFF94A3B8),
            fontSize = 13.sp,
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 8.dp)
        )

        Card(
            colors = CardDefaults.cardColors(containerColor = Color(0xFF1E293B)),
            shape = RoundedCornerShape(12.dp),
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
        ) {
            if (logs.isEmpty()) {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Text(
                        text = "Нажмите ВКЛЮЧИТЬ для создания TUN-интерфейса",
                        color = Color(0xFF64748B),
                        fontSize = 13.sp
                    )
                }
            } else {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    items(logs) { logLine ->
                        Text(
                            text = logLine,
                            color = Color(0xFFE2E8F0),
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun StatCard(title: String, value: String, modifier: Modifier = Modifier) {
    Card(
        colors = CardDefaults.cardColors(containerColor = Color(0xFF1E293B)),
        shape = RoundedCornerShape(12.dp),
        modifier = modifier
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(text = title, color = Color(0xFF94A3B8), fontSize = 12.sp)
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = value,
                color = Color.White,
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold
            )
        }
    }
}
