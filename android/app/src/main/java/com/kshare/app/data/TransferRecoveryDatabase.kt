package com.kshare.app.data

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Index
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.io.RandomAccessFile
import java.security.MessageDigest

/**
 * Room persistence for K-SHARE Android transfer recovery manifests, per-file chunk maps,
 * shared-storage publication status, and TTL-expiring encrypted clipboard sync history.
 *
 * Schema v2 adds explicit non-destructive migration preserving all existing user records.
 */
@Entity(
    tableName = "transfer_manifests",
    indices = [Index(value = ["state"])]
)
data class TransferManifestEntity(
    @PrimaryKey val transferId: String,
    val direction: String, // "send" | "receive"
    val peerDeviceId: String,
    val peerName: String,
    val senderFingerprint: String,
    val encrypted: Boolean,
    val keyScheme: String,
    val sessionId: String?,
    val sessionSaltBase64: String?,
    val totalBytes: Long,
    val state: String, // "awaiting-acceptance" | "transferring" | "verifying" | "publishing" | "paused" | "interrupted" | "completed" | "failed"
    val createdAt: Long,
    val updatedAt: Long,
    val destinationUri: String? = null,
    val destinationLabel: String? = null,
    val publishState: String = "pending" // "pending" | "verified-temp" | "publishing" | "published" | "publish-failed"
)

@Entity(
    tableName = "transfer_files",
    primaryKeys = ["transferId", "fileId"],
    indices = [Index(value = ["transferId"])]
)
data class TransferFileEntity(
    val transferId: String,
    val fileId: String,
    val name: String,
    val relativePath: String,
    val expectedSize: Long,
    val expectedSha256: String,
    val mimeType: String,
    val chunkSize: Int,
    val totalChunks: Int,
    val receivedChunksJson: String, // JSON int array
    val chunkHashesJson: String, // JSON map {"0": "sha256..."}
    val partFilePath: String, // Durable path inside context.filesDir/kshare_pending_parts/
    val state: String, // "pending" | "transferring" | "verifying" | "publishing" | "completed" | "corrupted" | "publish-failed"
    val updatedAt: Long,
    val publishedUri: String? = null,
    val publishedDisplayName: String? = null,
    val publishError: String? = null,
    val tempStorageKind: String = "files" // "files" (durable)
)

@Entity(tableName = "clipboard_history")
data class ClipboardHistoryEntity(
    @PrimaryKey val clipId: String,
    val senderDeviceId: String,
    val senderName: String,
    val contentType: String, // "text/plain" | "text/uri-list" | "image/png"
    val textContent: String?,
    val imageBase64: String?,
    val sensitive: Boolean,
    val direction: String, // "in" | "out"
    val createdAt: Long,
    val expiresAt: Long
)

@Dao
interface TransferRecoveryDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertManifest(manifest: TransferManifestEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertFile(file: TransferFileEntity)

    @Query("SELECT * FROM transfer_manifests WHERE transferId = :transferId LIMIT 1")
    suspend fun getManifest(transferId: String): TransferManifestEntity?

    @Query("SELECT * FROM transfer_manifests WHERE state NOT IN ('completed', 'cancelled', 'rejected') ORDER BY updatedAt DESC")
    suspend fun getIncompleteManifests(): List<TransferManifestEntity>

    @Query("SELECT * FROM transfer_files WHERE transferId = :transferId")
    suspend fun getFilesForTransfer(transferId: String): List<TransferFileEntity>

    @Query("UPDATE transfer_manifests SET state = :state, updatedAt = :updatedAt WHERE transferId = :transferId")
    suspend fun updateManifestState(transferId: String, state: String, updatedAt: Long = System.currentTimeMillis())

    @Query("UPDATE transfer_manifests SET state = :state, publishState = :publishState, updatedAt = :updatedAt WHERE transferId = :transferId")
    suspend fun updateManifestPublishState(
        transferId: String,
        state: String,
        publishState: String,
        updatedAt: Long = System.currentTimeMillis()
    )

    @Query("UPDATE transfer_files SET receivedChunksJson = :receivedChunksJson, chunkHashesJson = :chunkHashesJson, state = :state, updatedAt = :updatedAt WHERE transferId = :transferId AND fileId = :fileId")
    suspend fun updateFileProgress(
        transferId: String,
        fileId: String,
        receivedChunksJson: String,
        chunkHashesJson: String,
        state: String,
        updatedAt: Long = System.currentTimeMillis()
    )

    @Query("UPDATE transfer_files SET publishedUri = :publishedUri, publishedDisplayName = :publishedDisplayName, publishError = NULL, state = 'completed', updatedAt = :updatedAt WHERE transferId = :transferId AND fileId = :fileId")
    suspend fun markFilePublished(
        transferId: String,
        fileId: String,
        publishedUri: String,
        publishedDisplayName: String,
        updatedAt: Long = System.currentTimeMillis()
    )

    @Query("UPDATE transfer_files SET publishError = :error, state = 'publish-failed', updatedAt = :updatedAt WHERE transferId = :transferId AND fileId = :fileId")
    suspend fun markFilePublishFailed(
        transferId: String,
        fileId: String,
        error: String,
        updatedAt: Long = System.currentTimeMillis()
    )

    @Query("DELETE FROM transfer_manifests WHERE transferId = :transferId")
    suspend fun deleteManifest(transferId: String)

    @Query("DELETE FROM transfer_files WHERE transferId = :transferId")
    suspend fun deleteFilesForTransfer(transferId: String)
}

@Dao
interface ClipboardHistoryDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertClip(entry: ClipboardHistoryEntity)

    @Query("SELECT * FROM clipboard_history WHERE expiresAt > :now ORDER BY createdAt DESC LIMIT 50")
    suspend fun getActiveHistory(now: Long = System.currentTimeMillis()): List<ClipboardHistoryEntity>

    @Query("DELETE FROM clipboard_history WHERE expiresAt <= :now")
    suspend fun purgeExpired(now: Long = System.currentTimeMillis())

    @Query("DELETE FROM clipboard_history")
    suspend fun clearAll()
}

@Database(
    entities = [
        TransferManifestEntity::class,
        TransferFileEntity::class,
        ClipboardHistoryEntity::class
    ],
    version = 2,
    exportSchema = true
)
abstract class KShareDatabase : RoomDatabase() {
    abstract fun transferRecoveryDao(): TransferRecoveryDao
    abstract fun clipboardHistoryDao(): ClipboardHistoryDao

    companion object {
        @Volatile
        private var INSTANCE: KShareDatabase? = null

        val MIGRATION_1_2_SQL = listOf(
            "ALTER TABLE transfer_manifests ADD COLUMN destinationUri TEXT",
            "ALTER TABLE transfer_manifests ADD COLUMN destinationLabel TEXT",
            "ALTER TABLE transfer_manifests ADD COLUMN publishState TEXT NOT NULL DEFAULT 'pending'",
            "ALTER TABLE transfer_files ADD COLUMN publishedUri TEXT",
            "ALTER TABLE transfer_files ADD COLUMN publishedDisplayName TEXT",
            "ALTER TABLE transfer_files ADD COLUMN publishError TEXT",
            "ALTER TABLE transfer_files ADD COLUMN tempStorageKind TEXT NOT NULL DEFAULT 'files'",
            "CREATE INDEX IF NOT EXISTS index_transfer_manifests_state ON transfer_manifests (state)",
            "CREATE INDEX IF NOT EXISTS index_transfer_files_transferId ON transfer_files (transferId)"
        )

        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                for (statement in MIGRATION_1_2_SQL) {
                    db.execSQL(statement)
                }
            }
        }

        fun getInstance(context: Context): KShareDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    KShareDatabase::class.java,
                    "kshare_recovery.db"
                )
                    .addMigrations(MIGRATION_1_2)
                    .build()
                    .also { INSTANCE = it }
            }
        }
    }
}

data class RestoredTransferRecord(
    val manifest: TransferManifestEntity,
    val files: List<TransferFileEntity>,
    val verifiedChunksByFile: Map<String, Set<Int>>,
    val missingChunksByFile: Map<String, List<Int>>,
    val valid: Boolean,
    val rejectionReason: String? = null
)

object TransferRecoveryCodec {
    private val json = Json { ignoreUnknownKeys = true }

    fun encodeChunkSet(chunks: Set<Int>): String = json.encodeToString(chunks.sorted())
    fun decodeChunkSet(raw: String): Set<Int> = runCatching {
        json.decodeFromString<List<Int>>(raw).toSet()
    }.getOrDefault(emptySet())

    fun encodeChunkHashes(hashes: Map<Int, String>): String = json.encodeToString(
        hashes.mapKeys { it.key.toString() }
    )

    fun decodeChunkHashes(raw: String): Map<Int, String> = runCatching {
        json.decodeFromString<Map<String, String>>(raw).mapNotNull { (k, v) ->
            k.toIntOrNull()?.let { it to v.lowercase() }
        }.toMap()
    }.getOrDefault(emptyMap())

    /**
     * Revalidates a persisted .kshare.part file against expected chunk sizes and SHA-256 digests.
     * Any corrupted chunk index is dropped so the sender retransmits only missing/bad chunks.
     * Rejects invalid metadata cleanly instead of falsely marking an interrupted transfer completed.
     */
    fun revalidatePartFile(entity: TransferFileEntity): Pair<Set<Int>, List<Int>> {
        if (entity.chunkSize <= 0 || entity.totalChunks <= 0 || entity.expectedSize < 0) {
            return emptySet<Int>() to emptyList()
        }
        val partFile = File(entity.partFilePath)
        if (!partFile.exists() || !partFile.isFile) {
            val allMissing = (0 until entity.totalChunks).toList()
            return emptySet<Int>() to allMissing
        }
        val recordedChunks = decodeChunkSet(entity.receivedChunksJson)
        val recordedHashes = decodeChunkHashes(entity.chunkHashesJson)
        val verified = mutableSetOf<Int>()
        val fileLen = partFile.length()

        runCatching {
            RandomAccessFile(partFile, "r").use { raf ->
                for (idx in recordedChunks) {
                    if (idx < 0 || idx >= entity.totalChunks) continue
                    val offset = idx.toLong() * entity.chunkSize.toLong()
                    val expectedChunkLen = minOf(
                        entity.chunkSize.toLong(),
                        maxOf(0L, entity.expectedSize - offset)
                    ).toInt()
                    if (expectedChunkLen < 0 || offset + expectedChunkLen > fileLen) continue
                    val buf = ByteArray(expectedChunkLen)
                    raf.seek(offset)
                    raf.readFully(buf)
                    val expectedHash = recordedHashes[idx]
                    if (expectedHash != null && Regex("^[a-f0-9]{64}$").matches(expectedHash)) {
                        val actualHash = MessageDigest.getInstance("SHA-256")
                            .digest(buf)
                            .joinToString("") { "%02x".format(it) }
                        if (actualHash == expectedHash) {
                            verified.add(idx)
                        }
                    } else if (expectedChunkLen == 0) {
                        verified.add(idx)
                    }
                }
            }
        }

        val missing = (0 until entity.totalChunks).filterNot { it in verified }
        return verified to missing
    }

    suspend fun restoreInterruptedTransfers(dao: TransferRecoveryDao): List<RestoredTransferRecord> {
        val incomplete = dao.getIncompleteManifests()
        val restored = mutableListOf<RestoredTransferRecord>()
        for (manifest in incomplete) {
            if (manifest.state == "completed") continue
            val files = dao.getFilesForTransfer(manifest.transferId)
            if (files.isEmpty()) {
                dao.updateManifestState(manifest.transferId, "failed")
                restored += RestoredTransferRecord(
                    manifest = manifest.copy(state = "failed"),
                    files = emptyList(),
                    verifiedChunksByFile = emptyMap(),
                    missingChunksByFile = emptyMap(),
                    valid = false,
                    rejectionReason = "Missing file manifests"
                )
                continue
            }

            if (manifest.direction == "receive") {
                val verifiedMap = mutableMapOf<String, Set<Int>>()
                val missingMap = mutableMapOf<String, List<Int>>()
                var metadataValid = true
                var allFilesCompleteOnDisk = true
                var reason: String? = null

                for (f in files) {
                    if (f.chunkSize <= 0 || f.totalChunks <= 0 || f.expectedSize < 0 || f.partFilePath.isBlank()) {
                        metadataValid = false
                        allFilesCompleteOnDisk = false
                        reason = "Corrupted resume metadata for ${f.name}"
                        dao.updateFileProgress(f.transferId, f.fileId, "[]", "{}", "corrupted")
                        continue
                    }
                    val (verified, missing) = revalidatePartFile(f)
                    verifiedMap[f.fileId] = verified
                    missingMap[f.fileId] = missing
                    val partFile = File(f.partFilePath)
                    val fileCompleteOnDisk = missing.isEmpty() && partFile.exists() && partFile.length() == f.expectedSize
                    if (!fileCompleteOnDisk) {
                        allFilesCompleteOnDisk = false
                    }
                    val validHashes = decodeChunkHashes(f.chunkHashesJson).filterKeys { it in verified }
                    val fileState = if (fileCompleteOnDisk) "publish-failed" else "interrupted"
                    dao.updateFileProgress(
                        f.transferId,
                        f.fileId,
                        encodeChunkSet(verified),
                        encodeChunkHashes(validHashes),
                        fileState
                    )
                }

                val newState = when {
                    !metadataValid -> "failed"
                    allFilesCompleteOnDisk -> "publish-failed"
                    else -> "interrupted"
                }
                val newPublishState = if (allFilesCompleteOnDisk && metadataValid) "publish-failed" else manifest.publishState
                dao.updateManifestPublishState(manifest.transferId, newState, newPublishState)
                restored += RestoredTransferRecord(
                    manifest = manifest.copy(state = newState, publishState = newPublishState),
                    files = files,
                    verifiedChunksByFile = verifiedMap,
                    missingChunksByFile = missingMap,
                    valid = metadataValid,
                    rejectionReason = reason
                )
            } else {
                dao.updateManifestState(manifest.transferId, "interrupted")
                restored += RestoredTransferRecord(
                    manifest = manifest.copy(state = "interrupted"),
                    files = files,
                    verifiedChunksByFile = emptyMap(),
                    missingChunksByFile = emptyMap(),
                    valid = true
                )
            }
        }
        return restored
    }
}
