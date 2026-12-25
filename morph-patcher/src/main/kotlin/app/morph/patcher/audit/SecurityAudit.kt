package app.morph.patcher.audit

import app.morph.patcher.bundle.DeclaredCapabilities
import app.morph.patcher.engine.PatchedApkCandidate
import app.morph.patcher.engine.SecurityAuditGate
import app.morph.patcher.engine.SecurityAuditVerdict
import app.morph.patcher.signing.SecurityAuditMetadata
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * The Security Audit: compares the Target APK with the unsigned candidate and approves it only when
 * every difference is covered by the Capability Manifest. Anything it cannot read rejects.
 */
class SecurityAudit : SecurityAuditGate {
    private companion object {
        const val MANIFEST = "AndroidManifest.xml"
        const val RESOURCES = "resources.arsc"
        const val MAX_PARSED_ENTRY_BYTES = 512 * 1024 * 1024
        val DEX_ENTRY = Regex("""^classes\d*\.dex$""")

        /** Libraries every Android device provides to an app; anything else must ship inside the APK. */
        val SYSTEM_LIBRARIES = setOf(
            "libc.so", "libm.so", "libdl.so", "liblog.so", "libz.so", "libandroid.so", "libEGL.so",
            "libGLESv1_CM.so", "libGLESv2.so", "libGLESv3.so", "libjnigraphics.so", "libOpenSLES.so",
            "libOpenMAXAL.so", "libmediandk.so", "libvulkan.so", "libaaudio.so", "libcamera2ndk.so",
            "libnativewindow.so", "libsync.so", "libstdc++.so",
        )
        val ABI_MACHINES = mapOf("arm64-v8a" to 183, "x86_64" to 62)
    }

    override fun audit(candidate: PatchedApkCandidate): SecurityAuditVerdict {
        val findings = LinkedHashSet<String>()
        val report = try {
            inspect(candidate, findings)
        } catch (e: Exception) {
            findings += "Security Audit could not analyse the candidate: ${e.message ?: e.javaClass.simpleName}"
            null
        }
        return if (report != null && findings.isEmpty()) {
            SecurityAuditVerdict.Approved(
                SecurityAuditMetadata(status = "PASSED", targetPackage = candidate.targetPackage, report = report)
            )
        } else {
            SecurityAuditVerdict.Rejected(findings.toList())
        }
    }

    private fun inspect(candidate: PatchedApkCandidate, findings: MutableSet<String>): SecurityAuditReport {
        val capabilities = candidate.bundle.manifest.capabilities
        ZipFile(candidate.targetApk.toFile()).use { target ->
            ZipFile(candidate.candidateApk.toFile()).use { patched ->
                val before = index(target)
                val after = index(patched)

                checkOtherEntries(target, before, patched, after, findings)
                val libraries = auditNativeLibraries(target, before, patched, after, capabilities, findings)

                val problems = mutableListOf<String>()
                fun manifestBytes(zip: ZipFile, entries: Map<String, ZipEntry>) = read(
                    zip, requireNotNull(entries[MANIFEST]) { "$MANIFEST is missing" },
                )
                val oldManifestBytes = manifestBytes(target, before)
                val newManifestBytes = manifestBytes(patched, after)
                val manifest = if (oldManifestBytes.contentEquals(newManifestBytes)) {
                    null
                } else {
                    ManifestAudit.compare(
                        ManifestAudit.parse(oldManifestBytes), ManifestAudit.parse(newManifestBytes),
                        capabilities, problems,
                    )
                }

                val strings = LinkedHashMap<String, String>()
                manifest?.newMetaDataValues?.forEach { strings.putIfAbsent(it, MANIFEST) }

                val oldTable = before[RESOURCES]?.let { read(target, it) }
                val newTable = after[RESOURCES]?.let { read(patched, it) }
                if (!oldTable.contentEquals(newTable)) {
                    require(oldTable != null && newTable != null) { "$RESOURCES was added or removed" }
                    val references = manifest?.referencedResources
                        ?: ManifestAudit.referencedResources(ManifestAudit.parse(newManifestBytes))
                    ResourceAudit.compare(oldTable, newTable, references, problems)
                        .forEach { strings.putIfAbsent(it, RESOURCES) }
                }

                fun dexEntries(zip: ZipFile, entries: Map<String, ZipEntry>) =
                    entries.filterKeys(DEX_ENTRY::matches).mapValues { read(zip, it.value) }
                val dex = DexAudit.compare(dexEntries(target, before), dexEntries(patched, after))
                findings += problems
                findings += dex.findings
                checkClasses(candidate, target, before, dex, capabilities, findings)
                for ((text, site) in dex.strings) strings.putIfAbsent(text, site)

                val hosts = checkNetwork(strings, dex.symbols.any(CodeRisks::isNetworkApi), capabilities, findings)
                checkCode(dex, libraries, capabilities, findings)

                return SecurityAuditReport(
                    permissionsAdded = manifest?.permissionsAdded.orEmpty(),
                    componentsAdded = manifest?.componentsAdded.orEmpty(),
                    nativeLibraryChanges = libraries,
                    addedClasses = dex.addedClasses.map(::className),
                    modifiedClasses = dex.modifiedClasses.map(::className),
                    networkHosts = hosts,
                )
            }
        }
    }

    private fun className(descriptor: String) = descriptor.removePrefix("L").removeSuffix(";").replace('/', '.')

    private fun index(zip: ZipFile): Map<String, ZipEntry> {
        val entries = LinkedHashMap<String, ZipEntry>()
        for (entry in zip.entries()) {
            require(entries.put(entry.name, entry) == null) { "APK repeats the entry '${entry.name}'" }
        }
        return entries
    }

    private fun read(zip: ZipFile, entry: ZipEntry): ByteArray {
        val bytes = zip.getInputStream(entry).use { it.readNBytes(MAX_PARSED_ENTRY_BYTES + 1) }
        require(bytes.size <= MAX_PARSED_ENTRY_BYTES) { "APK entry '${entry.name}' is too large to audit" }
        return bytes
    }

    private fun sha256(zip: ZipFile, entry: ZipEntry): String {
        val digest = MessageDigest.getInstance("SHA-256")
        zip.getInputStream(entry).use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                digest.update(buffer, 0, read)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    /** A Patch can only rewrite DEX, resources, and the Manifest; every other entry must be untouched. */
    private fun checkOtherEntries(
        target: ZipFile,
        before: Map<String, ZipEntry>,
        patched: ZipFile,
        after: Map<String, ZipEntry>,
        findings: MutableSet<String>,
    ) {
        for (name in before.keys + after.keys) {
            if (name == MANIFEST || name == RESOURCES || name.endsWith(".so") || DEX_ENTRY.matches(name)) continue
            val old = before[name]
            val new = after[name]
            when {
                old == null -> findings += "APK entry added: $name"
                new == null -> findings += "APK entry removed: $name"
                sha256(target, old) != sha256(patched, new) -> findings += "APK entry changed: $name"
            }
        }
    }

    private fun auditNativeLibraries(
        target: ZipFile,
        before: Map<String, ZipEntry>,
        patched: ZipFile,
        after: Map<String, ZipEntry>,
        capabilities: DeclaredCapabilities,
        findings: MutableSet<String>,
    ): List<NativeLibraryChange> {
        val changes = mutableListOf<NativeLibraryChange>()
        for (path in (before.keys + after.keys).filter { it.endsWith(".so") }.sorted()) {
            val oldHash = before[path]?.let { sha256(target, it) }
            val newHash = after[path]?.let { sha256(patched, it) }
            if (oldHash == newHash) continue
            val change = when {
                oldHash == null -> "added"
                newHash == null -> "removed"
                else -> "modified"
            }
            changes += NativeLibraryChange(path, change, newHash ?: oldHash!!)
            if (path !in capabilities.allowedNativeLibraries) {
                findings += "Native library $change without declaration: $path"
            }
            after[path]?.takeIf { newHash != null }?.let { checkElf(path, read(patched, it), after.keys, findings) }
        }
        return changes
    }

    /** A declaration allows the file to change, never a risky load-time behaviour inside it. */
    private fun checkElf(path: String, bytes: ByteArray, entries: Set<String>, findings: MutableSet<String>) {
        val parts = path.split('/')
        val machine = parts.takeIf { it.size == 3 && it[0] == "lib" }?.let { ABI_MACHINES[it[1]] }
        if (machine == null) {
            findings += "Native library $path is not under a supported 64-bit ABI directory"
            return
        }
        val elf = try {
            ElfInspector.inspect(bytes)
        } catch (e: IllegalArgumentException) {
            findings += "Native library $path has an unreadable ELF header: ${e.message}"
            return
        }
        if (elf.machine != machine) findings += "Native library $path is built for another machine (${elf.machine})"
        for (constructor in elf.constructors) {
            findings += "Native library $path runs a constructor at load time: $constructor"
        }
        for (needed in elf.needed) {
            val bundled = '/' !in needed && "lib/${parts[1]}/$needed" in entries
            if (needed !in SYSTEM_LIBRARIES && !bundled) findings += "Native library $path has foreign DT_NEEDED: $needed"
        }
        for ((tag, values) in listOf("DT_RPATH" to elf.rpath, "DT_RUNPATH" to elf.runpath)) {
            for (value in values) {
                if (value.split(':').any { it != "\$ORIGIN" && it != "\${ORIGIN}" }) {
                    findings += "Native library $path has dangerous $tag: $value"
                }
            }
        }
    }

    private fun checkClasses(
        candidate: PatchedApkCandidate,
        target: ZipFile,
        before: Map<String, ZipEntry>,
        dex: DexAuditResult,
        capabilities: DeclaredCapabilities,
        findings: MutableSet<String>,
    ) {
        for (removed in dex.removedClasses) findings += "DEX: class ${className(removed)} was removed"

        // No Capability Manifest field lets a Runtime Extension stand in for a class of the Target APK.
        val targetClasses = before.filterKeys(DEX_ENTRY::matches).values
            .flatMap { dexTypes(read(target, it)) }.toSet()
        for (extension in candidate.runtimeExtensions) {
            if (!extension.entryName.endsWith(".mre")) {
                findings += "Runtime Extension '${extension.entryName}' is not a .mre entry"
            }
            for (type in dexTypes(extension.dexBytes).filter { it in targetClasses }) {
                findings += "Runtime Extension '${extension.entryName}' replaces the Target APK class ${className(type)}"
            }
        }

        val added = dex.addedClasses.map(::className)
        if (added.size > capabilities.maxAddedClasses) {
            findings += "DEX: ${added.size} new classes exceed maxAddedClasses=${capabilities.maxAddedClasses}"
        }
        for (name in added) {
            if (capabilities.allowedClassPrefixes.none { name.startsWith("$it.") }) {
                findings += "DEX: new class $name is outside the declared class prefixes"
            }
        }
    }

    private fun dexTypes(bytes: ByteArray): List<String> = com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
        .fromInputStream(null, ByteArrayInputStream(bytes)).classes.map { it.type }

    private fun checkNetwork(
        strings: Map<String, String>,
        usesNetwork: Boolean,
        capabilities: DeclaredCapabilities,
        findings: MutableSet<String>,
    ): List<String> {
        val declared = capabilities.allowedNetworkHosts.mapNotNull(NetworkLiterals::declaredHost).toSet()
        val hosts = sortedSetOf<String>()
        for ((text, site) in strings) {
            // A resource string is data the app itself may use as a host.
            for (endpoint in NetworkLiterals.find(text, namesAllowed = !usesNetwork && site != RESOURCES)) {
                if (endpoint.host != null && endpoint.host in declared) {
                    hosts += endpoint.host
                } else {
                    findings += "Undeclared network endpoint '${endpoint.literal}' in $site"
                }
            }
        }
        return hosts.toList()
    }

    private fun checkCode(
        dex: DexAuditResult,
        libraries: List<NativeLibraryChange>,
        capabilities: DeclaredCapabilities,
        findings: MutableSet<String>,
    ) {
        // The Capability Manifest cannot say which class may use which library, so a native method is
        // only accepted in a newly added class, and only when a declared library arrives with it.
        val bringsLibrary = libraries.any { it.change != "removed" && it.path in capabilities.allowedNativeLibraries }
        val added = dex.addedClasses.toSet()
        for (symbol in dex.symbols) {
            val name = CodeRisks.describe(symbol)
            val category = CodeRisks.forbidden(symbol, dex.classLoaderSubclasses)
            when {
                category != null -> findings += "Code: $category via $name in ${symbol.site}"
                symbol.type == "native" && !(bringsLibrary && symbol.site.substringBefore("->") in added) ->
                    findings += "Code: new native method in ${symbol.site} without a declared native library"
                CodeRisks.isNetworkApi(symbol) && capabilities.allowedNetworkHosts.isEmpty() ->
                    findings += "Code: network API $name in ${symbol.site} without any declared host"
            }
        }
    }
}
