package com.kshare.app.storage

import android.content.ContentValues
import android.content.Context
import android.media.MediaScannerConnection
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.StatFs
import android.provider.MediaStore
import androidx.annotation.RequiresApi
import androidx.documentfile.provider.DocumentFile
import com.kshare.app.protocol.ProtocolCanonicalizer
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.security.MessageDigest

class InsufficientStorageException(message: String) : IOException(message)

enum class MediaCollectionTarget {
    DOWNLOADS,
    IMAGES,
    VIDEO,
    AUDIO
}

data class PublishedFileResult(
    val uri: String,
    val displayName: String,
    val relativeFolder: String,
    val bytesWritten: Long,
    val collection: MediaCollectionTarget,
    val usedSafDestination: Boolean
)

/**
 * Pure JVM helpers for safe duplicate filename resolution, hierarchy sanitization,
 * and MediaStore collection selection (testable without Android instrumentation).
 */
object SharedStorageRules {
    const val DEFAULT_ROOT_FOLDER = "K-SHARE"

    fun sanitizeHierarchySegments(rawRelativePath: String): List<String> {
        val cleaned = ProtocolCanonicalizer.sanitizeRelativePath(rawRelativePath)
        return cleaned.split("/")
            .map { seg ->
                seg.replace(Regex("[\\\\:*?\"<>|\\u0000-\\u001F]"), "_").trim()
            }
            .filter { it.isNotEmpty() && it != "." && it != ".." }
            .ifEmpty { listOf("kshare-item-${System.currentTimeMillis()}") }
    }

    /**
     * Generates a non-colliding filename while preserving extension (e.g. "report.pdf" -> "report (1).pdf").
     * Never silently overwrites an existing user file.
     */
    fun resolveUniqueFileName(desiredName: String, existingNames: Set<String>): String {
        val lowerExisting = existingNames.map { it.lowercase() }.toSet()
        if (desiredName.lowercase() !in lowerExisting) return desiredName

        val dotIdx = desiredName.lastIndexOf('.')
        val hasExtension = dotIdx > 0 && dotIdx < desiredName.length - 1
        val stem = if (hasExtension) desiredName.substring(0, dotIdx) else desiredName
        val ext = if (hasExtension) desiredName.substring(dotIdx) else ""

        var counter = 1
        while (counter < 100_000) {
            val candidate = "$stem ($counter)$ext"
            if (candidate.lowercase() !in lowerExisting) {
                return candidate
            }
            counter++
        }
        return "$stem (${System.currentTimeMillis()})$ext"
    }

    fun selectMediaCollection(mimeType: String, preserveNestedFolder: Boolean): MediaCollectionTarget {
        val lower = mimeType.lowercase()
        // Nested folder bundles stay together inside Download/K-SHARE/<folder>/... to preserve structure.
        if (preserveNestedFolder) return MediaCollectionTarget.DOWNLOADS
        return when {
            lower.startsWith("image/") -> MediaCollectionTarget.IMAGES
            lower.startsWith("video/") -> MediaCollectionTarget.VIDEO
            lower.startsWith("audio/") -> MediaCollectionTarget.AUDIO
            else -> MediaCollectionTarget.DOWNLOADS
        }
    }

    fun hasSufficientSpace(availableBytes: Long, requiredBytes: Long, safetyMarginBytes: Long = 16L * 1024 * 1024): Boolean {
        if (requiredBytes < 0L || safetyMarginBytes < 0L) return false
        if (availableBytes < safetyMarginBytes) return false
        return (availableBytes - safetyMarginBytes) >= requiredBytes
    }
}

/**
 * Publishes SHA-256-verified files from durable app storage (filesDir) into Android shared storage:
 * - Default: Internal storage/Download/K-SHARE (via MediaStore.Downloads on API 29+, public dir on API 26-28)
 * - Single images/videos/audio: published into appropriate MediaStore collection so they appear in Gallery/Media apps
 * - Optional user-selected SAF tree URI with persisted read/write permissions
 * - Zero MANAGE_EXTERNAL_STORAGE required, works completely offline, never overwrites existing user files.
 */
class SharedStoragePublisher(private val context: Context) {
    private val prefs = context.getSharedPreferences("kshare_storage_prefs", Context.MODE_PRIVATE)

    fun getCustomSafTreeUri(): Uri? {
        val raw = prefs.getString("saf_destination_uri", null) ?: return null
        return runCatching { Uri.parse(raw) }.getOrNull()
    }

    fun getDestinationDisplayLabel(): String {
        val custom = getCustomSafTreeUri()
        if (custom != null) {
            val label = prefs.getString("saf_destination_label", null)
            return label ?: "Custom folder (${custom.lastPathSegment ?: "SAF"})"
        }
        return "Internal storage/Download/${SharedStorageRules.DEFAULT_ROOT_FOLDER}"
    }

    fun saveCustomSafDestination(treeUri: Uri, label: String? = null) {
        val doc = DocumentFile.fromTreeUri(context, treeUri)
        val resolvedLabel = label ?: doc?.name ?: "Selected folder"
        prefs.edit()
            .putString("saf_destination_uri", treeUri.toString())
            .putString("saf_destination_label", resolvedLabel)
            .apply()
    }

    fun clearCustomSafDestination() {
        prefs.edit()
            .remove("saf_destination_uri")
            .remove("saf_destination_label")
            .apply()
    }

    fun getAvailableBytesForTempStorage(): Long = runCatching {
        StatFs(context.filesDir.absolutePath).availableBytes
    }.getOrDefault(Long.MAX_VALUE)

    fun getAvailableBytesForSharedStorage(): Long = runCatching {
        val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        if (!dir.exists()) {
            StatFs(context.filesDir.absolutePath).availableBytes
        } else {
            StatFs(dir.absolutePath).availableBytes
        }
    }.getOrDefault(Long.MAX_VALUE)

    /**
     * Streams a verified durable temp file into the active public destination (SAF or Download/K-SHARE).
     * Re-checks bytes written and confirms publication succeeded before returning.
     * Caller MUST keep the temp file until this returns Result.success.
     */
    fun publishVerifiedFile(
        verifiedTempFile: File,
        relativePath: String,
        mimeType: String,
        expectedSize: Long,
        expectedSha256Hex: String,
        overrideSafTreeUri: Uri? = null
    ): Result<PublishedFileResult> = runCatching {
        check(verifiedTempFile.exists() && verifiedTempFile.isFile) {
            "Verified source temp file missing: ${verifiedTempFile.name}"
        }
        check(verifiedTempFile.length() == expectedSize) {
            "Source temp file size mismatch (${verifiedTempFile.length()} != $expectedSize)"
        }

        val segments = SharedStorageRules.sanitizeHierarchySegments(relativePath)
        val fileName = segments.last()
        val nestedFolders = if (segments.size > 1) segments.dropLast(1) else emptyList()
        val safeMime = mimeType.ifBlank { "application/octet-stream" }

        val customTreeUri = overrideSafTreeUri ?: getCustomSafTreeUri()
        if (customTreeUri != null) {
            return@runCatching publishToSafTree(
                treeUri = customTreeUri,
                sourceFile = verifiedTempFile,
                nestedFolders = nestedFolders,
                desiredFileName = fileName,
                mimeType = safeMime,
                expectedSize = expectedSize,
                expectedSha256Hex = expectedSha256Hex
            )
        }

        // Strict StatFs space guard for default internal public Downloads/media storage.
        // External SAF volumes (SD card / USB OTG) enforce their own capacity directly during stream write.
        val availableBytes = getAvailableBytesForSharedStorage()
        if (!SharedStorageRules.hasSufficientSpace(availableBytes, expectedSize)) {
            throw InsufficientStorageException(
                "Insufficient storage space: need ${expectedSize / (1024 * 1024)} MB (+16 MB margin), available ${availableBytes / (1024 * 1024)} MB"
            )
        }

        return@runCatching if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            publishViaMediaStore(
                sourceFile = verifiedTempFile,
                nestedFolders = nestedFolders,
                desiredFileName = fileName,
                mimeType = safeMime,
                expectedSize = expectedSize,
                expectedSha256Hex = expectedSha256Hex
            )
        } else {
            publishLegacyPublicDownloads(
                sourceFile = verifiedTempFile,
                nestedFolders = nestedFolders,
                desiredFileName = fileName,
                mimeType = safeMime,
                expectedSize = expectedSize,
                expectedSha256Hex = expectedSha256Hex
            )
        }
    }

    private fun publishToSafTree(
        treeUri: Uri,
        sourceFile: File,
        nestedFolders: List<String>,
        desiredFileName: String,
        mimeType: String,
        expectedSize: Long,
        expectedSha256Hex: String
    ): PublishedFileResult {
        var currentDir = DocumentFile.fromTreeUri(context, treeUri)
            ?: throw IOException("Selected SAF destination is no longer accessible")

        for (folder in nestedFolders) {
            currentDir = currentDir.findFile(folder)?.takeIf { it.isDirectory }
                ?: currentDir.createDirectory(folder)
                ?: throw IOException("Failed to create folder '$folder' in selected destination")
        }

        val existingNames = currentDir.listFiles().mapNotNull { it.name }.toSet()
        val uniqueName = SharedStorageRules.resolveUniqueFileName(desiredFileName, existingNames)
        val created = currentDir.createFile(mimeType, uniqueName)
            ?: throw IOException("Failed to create destination file '$uniqueName' via SAF")

        val written = try {
            streamCopyWithDigest(sourceFile, created.uri, expectedSize, expectedSha256Hex)
        } catch (err: Throwable) {
            runCatching { created.delete() }
            throw err
        }

        val actualDisplayName = created.name ?: uniqueName
        val relFolder = nestedFolders.joinToString("/")
        return PublishedFileResult(
            uri = created.uri.toString(),
            displayName = actualDisplayName,
            relativeFolder = relFolder,
            bytesWritten = written,
            collection = SharedStorageRules.selectMediaCollection(mimeType, nestedFolders.isNotEmpty()),
            usedSafDestination = true
        )
    }

    @RequiresApi(Build.VERSION_CODES.Q)
    private fun publishViaMediaStore(
        sourceFile: File,
        nestedFolders: List<String>,
        desiredFileName: String,
        mimeType: String,
        expectedSize: Long,
        expectedSha256Hex: String
    ): PublishedFileResult {
        val resolver = context.contentResolver
        val isNested = nestedFolders.isNotEmpty()
        val collectionTarget = SharedStorageRules.selectMediaCollection(mimeType, isNested)

        val (collectionUri, basePublicDir) = when (collectionTarget) {
            MediaCollectionTarget.IMAGES ->
                MediaStore.Images.Media.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY) to Environment.DIRECTORY_PICTURES
            MediaCollectionTarget.VIDEO ->
                MediaStore.Video.Media.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY) to Environment.DIRECTORY_MOVIES
            MediaCollectionTarget.AUDIO ->
                MediaStore.Audio.Media.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY) to Environment.DIRECTORY_MUSIC
            MediaCollectionTarget.DOWNLOADS ->
                MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY) to Environment.DIRECTORY_DOWNLOADS
        }

        val relativeDir = buildString {
            append(basePublicDir)
            append("/")
            append(SharedStorageRules.DEFAULT_ROOT_FOLDER)
            if (nestedFolders.isNotEmpty()) {
                append("/")
                append(nestedFolders.joinToString("/"))
            }
            append("/")
        }

        val existingNames = queryExistingMediaStoreNames(collectionUri, relativeDir)
        val uniqueName = SharedStorageRules.resolveUniqueFileName(desiredFileName, existingNames)

        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, uniqueName)
            put(MediaStore.MediaColumns.MIME_TYPE, mimeType)
            put(MediaStore.MediaColumns.RELATIVE_PATH, relativeDir)
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }

        val itemUri = resolver.insert(collectionUri, values)
            ?: throw IOException("MediaStore failed to allocate entry for $uniqueName in $relativeDir")

        val written = try {
            streamCopyWithDigest(sourceFile, itemUri, expectedSize, expectedSha256Hex)
        } catch (err: Throwable) {
            runCatching { resolver.delete(itemUri, null, null) }
            throw err
        }

        val finalizeValues = ContentValues().apply {
            put(MediaStore.MediaColumns.IS_PENDING, 0)
        }
        val updatedRows = resolver.update(itemUri, finalizeValues, null, null)
        if (updatedRows <= 0) {
            runCatching { resolver.delete(itemUri, null, null) }
            throw IOException("MediaStore failed to finalize IS_PENDING=0 for $uniqueName")
        }

        return PublishedFileResult(
            uri = itemUri.toString(),
            displayName = uniqueName,
            relativeFolder = relativeDir.trimEnd('/'),
            bytesWritten = written,
            collection = collectionTarget,
            usedSafDestination = false
        )
    }

    private fun queryExistingMediaStoreNames(collectionUri: Uri, relativeDir: String): Set<String> {
        val names = mutableSetOf<String>()
        val projection = arrayOf(MediaStore.MediaColumns.DISPLAY_NAME)
        val selection = "${MediaStore.MediaColumns.RELATIVE_PATH} = ? OR ${MediaStore.MediaColumns.RELATIVE_PATH} = ?"
        val normalizedWithSlash = if (relativeDir.endsWith("/")) relativeDir else "$relativeDir/"
        val normalizedNoSlash = normalizedWithSlash.trimEnd('/')
        runCatching {
            context.contentResolver.query(
                collectionUri,
                projection,
                selection,
                arrayOf(normalizedWithSlash, normalizedNoSlash),
                null
            )?.use { cursor ->
                val idx = cursor.getColumnIndex(MediaStore.MediaColumns.DISPLAY_NAME)
                if (idx >= 0) {
                    while (cursor.moveToNext()) {
                        cursor.getString(idx)?.let { names.add(it) }
                    }
                }
            }
        }
        return names
    }

    @Suppress("DEPRECATION")
    private fun publishLegacyPublicDownloads(
        sourceFile: File,
        nestedFolders: List<String>,
        desiredFileName: String,
        mimeType: String,
        expectedSize: Long,
        expectedSha256Hex: String
    ): PublishedFileResult {
        val baseDir = File(
            Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
            SharedStorageRules.DEFAULT_ROOT_FOLDER
        )
        val targetDir = if (nestedFolders.isNotEmpty()) {
            File(baseDir, nestedFolders.joinToString(File.separator))
        } else baseDir
        if (!targetDir.exists() && !targetDir.mkdirs()) {
            throw IOException("Unable to create Downloads directory: ${targetDir.absolutePath}")
        }
        if (!targetDir.canonicalPath.startsWith(baseDir.canonicalPath)) {
            throw SecurityException("Blocked path traversal outside Downloads/K-SHARE")
        }

        val existingNames = targetDir.list()?.toSet() ?: emptySet()
        val uniqueName = SharedStorageRules.resolveUniqueFileName(desiredFileName, existingNames)
        val destFile = File(targetDir, uniqueName)
        val digest = MessageDigest.getInstance("SHA-256")
        var total = 0L

        try {
            FileInputStream(sourceFile).use { input ->
                destFile.outputStream().use { output ->
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        digest.update(buf, 0, n)
                        output.write(buf, 0, n)
                        total += n
                    }
                    output.flush()
                    output.fd.sync()
                }
            }
            val actualSha = digest.digest().joinToString("") { "%02x".format(it) }
            check(total == expectedSize && actualSha.equals(expectedSha256Hex, ignoreCase = true)) {
                "Published file verification failed ($total bytes, sha=$actualSha)"
            }
        } catch (err: Throwable) {
            runCatching { destFile.delete() }
            throw err
        }

        MediaScannerConnection.scanFile(
            context,
            arrayOf(destFile.absolutePath),
            arrayOf(mimeType),
            null
        )

        return PublishedFileResult(
            uri = Uri.fromFile(destFile).toString(),
            displayName = uniqueName,
            relativeFolder = targetDir.relativeTo(Environment.getExternalStorageDirectory()).path,
            bytesWritten = total,
            collection = MediaCollectionTarget.DOWNLOADS,
            usedSafDestination = false
        )
    }

    private fun streamCopyWithDigest(
        sourceFile: File,
        destUri: Uri,
        expectedSize: Long,
        expectedSha256Hex: String
    ): Long {
        val digest = MessageDigest.getInstance("SHA-256")
        var total = 0L
        val out = context.contentResolver.openOutputStream(destUri, "w")
            ?: throw IOException("Unable to open output stream for $destUri")
        FileInputStream(sourceFile).use { input ->
            out.use { output ->
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    digest.update(buf, 0, n)
                    output.write(buf, 0, n)
                    total += n
                }
                output.flush()
            }
        }
        val actualSha = digest.digest().joinToString("") { "%02x".format(it) }
        check(total == expectedSize) { "Destination byte count mismatch ($total != $expectedSize)" }
        check(actualSha.equals(expectedSha256Hex, ignoreCase = true)) {
            "Destination SHA-256 mismatch ($actualSha != $expectedSha256Hex)"
        }
        return total
    }
}
