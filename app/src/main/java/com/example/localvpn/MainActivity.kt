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
import java.net.HttpURLConnection
import java.net.URL
import java.nio.ByteBuffer
import javax.net.ssl.HttpsURLConnection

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
        addLog(if (running) "DoH-туннель (1.1.1.1) активен — интернет работает" else "VPN-туннель остановлен")
    }

    fun recordDnsQuery(domain: String, bytes: Int, status: String) {
        _packetsIntercepted.value += 1
        _bytesTransferred.value += bytes
        addLog("[$status] $domain")
    }

    fun addLog(message: String) {
        val current = _logs.value.toMutableList()
        val time = java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.getDefault())
            .format(java.util.Date())
        current.add(0, "[$time] $message")
        if (current.size > 60) current.removeLast()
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
        private const val VIRTUAL_DNS = "10.0.0.53"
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
                .setSession("LocalShield DoH VPN")
                .setMtu(1500)
                .addAddress("10.0.0.2", 32)
                // Направляем в локальный TUN только DNS-запросы (10.0.0.53),
                // чтобы основной видео/веб-трафик не тормозил, а DNS шел через наш шифрованный DoH-прокси
                .addDnsServer(VIRTUAL_DNS)
                .addRoute(VIRTUAL_DNS, 32)

            // Исключаем само приложение из VPN, чтобы его HTTPS-запросы к Cloudflare не зацикливались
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
        val packet = ByteArray(32767)

        while (isActive && vpnInterface != null) {
            try {
                val length = inputStream.read(packet)
                if (length > 0) {
                    val copy = packet.copyOf(length)
                    launch {
                        handleIpPacket(copy, outputStream)
                    }
                } else {
                    delay(5)
                }
            } catch (e: Exception) {
                if (isActive) {
                    Log.e(TAG, "Ошибка чтения пакета: ${e.message}")
                }
                break
            }
        }
    }

    /**
     * Разбирает входящий IPv4/UDP DNS-пакет, отправляет запрос по HTTPS (DoH) на Cloudflare 1.1.1.1
     * и записывает готовый ответ обратно в TUN-интерфейс, чтобы браузер и YouTube мгновенно открывались.
     */
    private fun handleIpPacket(rawPacket: ByteArray, outputStream: FileOutputStream) {
        if (rawPacket.size < 28) return
        val version = (rawPacket[0].toInt() shr 4) and 0x0F
        if (version != 4) return

        val ihl = (rawPacket[0].toInt() and 0x0F) * 4
        val protocol = rawPacket[9].toInt() and 0xFF
        // Обрабатываем только UDP (17)
        if (protocol != 17 || rawPacket.size < ihl + 8) return

        val srcIp = rawPacket.copyOfRange(12, 16)
        val dstIp = rawPacket.copyOfRange(16, 20)

        val srcPort = ((rawPacket[ihl].toInt() and 0xFF) shl 8) or (rawPacket[ihl + 1].toInt() and 0xFF)
        val dstPort = ((rawPacket[ihl + 2].toInt() and 0xFF) shl 8) or (rawPacket[ihl + 3].toInt() and 0xFF)

        if (dstPort != 53) return

        val dnsPayloadOffset = ihl + 8
        if (rawPacket.size <= dnsPayloadOffset) return
        val dnsQuery = rawPacket.copyOfRange(dnsPayloadOffset, rawPacket.size)
        val domainName = extractDomainName(dnsQuery)

        // Отправляем DNS-запрос через шифрованный DNS-over-HTTPS (Cloudflare)
        val dnsResponse = queryCloudflareDoH(dnsQuery)
        if (dnsResponse != null) {
            val responsePacket = buildUdpIpv4Packet(
                srcIp = dstIp,
                dstIp = srcIp,
                srcPort = dstPort,
                dstPort = srcPort,
                payload = dnsResponse
            )
            synchronized(outputStream) {
                try {
                    outputStream.write(responsePacket)
                    outputStream.flush()
                } catch (e: Exception) {
                    Log.e(TAG, "Ошибка записи в TUN: ${e.message}")
                }
            }
            VpnStateManager.recordDnsQuery(domainName, dnsQuery.size + dnsResponse.size, "DoH OK")
        } else {
            VpnStateManager.recordDnsQuery(domainName, dnsQuery.size, "ERR")
        }
    }

    /**
     * Выполняет HTTPS POST-запрос (RFC 8484) к 1.1.1.1/dns-query
     */
    private fun queryCloudflareDoH(dnsQuery: ByteArray): ByteArray? {
        return try {
            val url = URL("https://1.1.1.1/dns-query")
            val conn = url.openConnection() as HttpsURLConnection
            conn.requestMethod = "POST"
            conn.setRequestProperty("Content-Type", "application/dns-message")
            conn.setRequestProperty("Accept", "application/dns-message")
            conn.connectTimeout = 4000
            conn.readTimeout = 4000
            conn.doOutput = true

            conn.outputStream.use { os ->
                os.write(dnsQuery)
                os.flush()
            }

            if (conn.responseCode == HttpURLConnection.HTTP_OK) {
                conn.inputStream.use { it.readBytes() }
            } else {
                null
            }
        } catch (e: Exception) {
            Log.e(TAG, "DoH ошибка: ${e.message}")
            null
        }
    }

    /**
     * Собирает валидный IPv4 + UDP пакет для возврата в виртуальный интерфейс Android
     */
    private fun buildUdpIpv4Packet(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLength = 8 + payload.size
        val totalLength = 20 + udpLength
        val buffer = ByteBuffer.allocate(totalLength)

        // IPv4 Header (20 байт)
        buffer.put(0x45.toByte()) // Version 4, IHL 5
        buffer.put(0x00.toByte()) // TOS
        buffer.putShort(totalLength.toShort())
        buffer.putShort(0x0000.toShort()) // Identification
        buffer.putShort(0x4000.toShort()) // Flags (Don't Fragment)
        buffer.put(64.toByte()) // TTL
        buffer.put(17.toByte()) // Protocol UDP
        buffer.putShort(0x0000.toShort()) // Checksum placeholder
        buffer.put(srcIp)
        buffer.put(dstIp)

        // Расчет контрольной суммы IPv4 заголовка
        val ipChecksum = calculateIpv4Checksum(buffer.array(), 0, 20)
        buffer.putShort(10, ipChecksum)

        // UDP Header (8 байт)
        buffer.putShort(srcPort.toShort())
        buffer.putShort(dstPort.toShort())
        buffer.putShort(udpLength.toShort())
        buffer.putShort(0x0000.toShort()) // UDP checksum (опционально 0 для IPv4)

        // DNS Payload
        buffer.put(payload)

        return buffer.array()
    }

    private fun calculateIpv4Checksum(buf: ByteArray, offset: Int, length: Int): Short {
        var sum = 0
        var i = offset
        while (i < offset + length) {
            if (i == offset + 10) {
                i += 2
                continue
            }
            val word = ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        while ((sum shr 16) > 0) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        return (sum.inv() and 0xFFFF).toShort()
    }

    /**
     * Извлекает читаемое имя домена из сырого DNS-запроса (например, youtube.com)
     */
    private fun extractDomainName(dnsQuery: ByteArray): String {
        return try {
            val sb = StringBuilder()
            var pos = 12 // Пропускаем 12-байтный заголовок DNS
            while (pos < dnsQuery.size) {
                val len = dnsQuery[pos].toInt() and 0xFF
                if (len == 0) break
                pos++
                if (pos + len > dnsQuery.size) break
                if (sb.isNotEmpty()) sb.append('.')
                sb.append(String(dnsQuery, pos, len, Charsets.UTF_8))
                pos += len
            }
            if (sb.isEmpty()) "unknown" else sb.toString()
        } catch (e: Exception) {
            "dns-query"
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
                text = "LocalShield DoH VPN",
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
                title = "DNS-запросов",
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
            text = "Журнал шифрованных DNS (Cloudflare DoH)",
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
                        text = "Нажмите ВКЛЮЧИТЬ для запуска DoH-защиты",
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
