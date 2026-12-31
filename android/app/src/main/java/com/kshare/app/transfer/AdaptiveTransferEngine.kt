package com.kshare.app.transfer

import android.content.Context
import android.net.Uri
import android.util.Base64
import com.kshare.app.protocol.KShareProtocolConstants
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.RandomAccessFile
import java.security.MessageDigest

data class ChunkStreamProgress(
    val bytesTransferred: Long,
    val totalBytes: Long,
    val measuredBytesPerSec: Double,
    val chunkIndex: Int,
    val totalChunks: Int
)

/**
 * Streaming, memory-bounded Android transfer engine.
 * Reads ContentResolver URIs via buffered 64 KiB chunks without loading files into RAM,
 * computes per-chunk & whole-file SHA-256 checksums, and supports resuming from verified offsets.
 */
class AdaptiveTransferEngine(private val context: Context) {

    suspend fun streamUriInChunks(
        uri: Uri,
        totalBytes: Long,
        alreadyVerifiedChunks: Set<Int> = emptySet(),
        chunkSize: Int = KShareProtocolConstants.DEFAULT_CHUNK_SIZE_BYTES,
        onChunkReady: suspend (chunkIndex: Int, dataBase64: String, chunkSha256: String, progress: ChunkStreamProgress) -> Boolean
    ): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val fullDigest = MessageDigest.getInstance("SHA-256")
            val totalChunks = maxOf(1, ((totalBytes + chunkSize - 1) / chunkSize).toInt())
            val buffer = ByteArray(chunkSize)
            var bytesSent = 0L
            val startNs = System.nanoTime()

            context.contentResolver.openInputStream(uri)?.use { input ->
                var chunkIdx = 0
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    fullDigest.update(buffer, 0, read)

                    if (alreadyVerifiedChunks.contains(chunkIdx)) {
                        bytesSent += read
                        chunkIdx++
                        continue
                    }

                    val slice = if (read == buffer.size) buffer else buffer.copyOf(read)
                    val chunkHash = MessageDigest.getInstance("SHA-256")
                        .digest(slice)
                        .joinToString("") { "%02x".format(it) }
                    val b64 = Base64.encodeToString(slice, Base64.NO_WRAP)

                    bytesSent += read
                    val elapsedSec = maxOf(0.05, (System.nanoTime() - startNs) / 1_000_000_000.0)
                    val progress = ChunkStreamProgress(
                        bytesTransferred = bytesSent,
                        totalBytes = totalBytes,
                        measuredBytesPerSec = bytesSent / elapsedSec,
                        chunkIndex = chunkIdx,
                        totalChunks = totalChunks
                    )
                    val accepted = onChunkReady(chunkIdx, b64, chunkHash, progress)
                    check(accepted) { "Chunk $chunkIdx rejected or interrupted" }
                    chunkIdx++
                }
            } ?: error("Unable to open input stream for $uri")

            fullDigest.digest().joinToString("") { "%02x".format(it) }
        }
    }

    fun writeVerifiedTempChunk(
        tempFile: File,
        byteOffset: Long,
        data: ByteArray,
        expectedSha256: String
    ): Boolean {
        val actual = MessageDigest.getInstance("SHA-256")
            .digest(data)
            .joinToString("") { "%02x".format(it) }
        if (actual != expectedSha256) return false

        RandomAccessFile(tempFile, "rw").use { raf ->
            raf.seek(byteOffset)
            raf.write(data)
        }
        return true
    }
}
