package app.morph.patcher.bundle

import app.morph.patcher.PatcherEngine

data class TargetPackageRule(
    val packageName: String,
    val allowedVersions: List<String> = emptyList(),
    val sourceCertificatePins: List<String> = emptyList(),
)

data class DeclaredCapabilities(
    val allowedPermissions: List<String> = emptyList(),
    val allowedExportedComponents: List<String> = emptyList(),
    val allowedNativeLibraries: List<String> = emptyList(),
    val allowedNetworkHosts: List<String> = emptyList(),
    val maxAddedClasses: Int = 0,
    /** Java packages that new Runtime Extension classes may live in. */
    val allowedClassPrefixes: List<String> = emptyList(),
)

data class PatchDescriptor(
    val id: String,
    val name: String,
    val description: String = "",
    val targetPackages: List<String> = emptyList(),
)

data class CapabilityManifest(
    val schemaVersion: Int,
    val bundleId: String,
    val bundleName: String,
    val version: String,
    val minPatcherEngineVersion: String,
    val targetPackages: List<TargetPackageRule>,
    val capabilities: DeclaredCapabilities,
    val patches: List<PatchDescriptor>,
    val runtimeExtensions: List<String> = emptyList(),
)

object CapabilityManifestParser {
    private val PACKAGE_REGEX = Regex("""[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+""")
    private val SHA256_HEX_REGEX = Regex("^[0-9a-f]{64}$")

    fun normalizeSha256Pin(raw: String): String {
        val cleaned = raw.trim().replace(":", "").lowercase()
        require(SHA256_HEX_REGEX.matches(cleaned)) {
            "Invalid SHA-256 Source Certificate Pin '$raw': expected 64 hexadecimal characters"
        }
        return cleaned
    }

    fun parse(json: String): CapabilityManifest {
        val root = SimpleJson.parse(json) as? JsonValue.Obj
            ?: throw IllegalArgumentException("Capability Manifest root must be a JSON object")

        val schemaVersion = root.requireInt("schemaVersion")
        require(schemaVersion == 1) {
            "Unsupported Capability Manifest schemaVersion $schemaVersion (supported: 1)"
        }

        val bundleId = root.requireNonBlankString("bundleId")
        val bundleName = root.optionalString("bundleName") ?: bundleId
        val version = root.requireNonBlankString("version")

        val minEngine = root.requireNonBlankString("minPatcherEngineVersion")
        require(PatcherEngine.isVersion(minEngine)) {
            "Invalid minPatcherEngineVersion '$minEngine': expected major.minor.patch"
        }

        val targetPackages = root.optionalArray("targetPackages").map { item ->
            val obj = item as? JsonValue.Obj
                ?: throw IllegalArgumentException("Each targetPackages item must be a JSON object")
            val pkgName = obj.requireNonBlankString("packageName")
            val allowedVersions = obj.optionalStringList("allowedVersions")
            val pins = obj.optionalStringList("sourceCertificatePins").map(::normalizeSha256Pin)
            TargetPackageRule(
                packageName = pkgName,
                allowedVersions = allowedVersions,
                sourceCertificatePins = pins,
            )
        }

        val capObj = root.optionalObj("capabilities")
        val capabilities = if (capObj != null) {
            val maxAdded = capObj.optionalInt("maxAddedClasses") ?: 0
            require(maxAdded >= 0) { "capabilities.maxAddedClasses must be >= 0" }
            DeclaredCapabilities(
                allowedPermissions = capObj.optionalStringList("allowedPermissions"),
                allowedExportedComponents = capObj.optionalStringList("allowedExportedComponents"),
                allowedNativeLibraries = capObj.optionalStringList("allowedNativeLibraries"),
                allowedNetworkHosts = capObj.optionalStringList("allowedNetworkHosts"),
                maxAddedClasses = maxAdded,
                allowedClassPrefixes = capObj.optionalStringList("allowedClassPrefixes").onEach {
                    require(PACKAGE_REGEX.matches(it)) { "Invalid class prefix '$it': expected a Java package name" }
                },
            )
        } else {
            DeclaredCapabilities()
        }

        val patches = root.optionalArray("patches").map { item ->
            val obj = item as? JsonValue.Obj
                ?: throw IllegalArgumentException("Each patches item must be a JSON object")
            val id = obj.requireNonBlankString("id")
            PatchDescriptor(
                id = id,
                name = obj.optionalString("name") ?: id,
                description = obj.optionalString("description") ?: "",
                targetPackages = obj.optionalStringList("targetPackages"),
            )
        }

        val runtimeExtensions = root.optionalStringList("runtimeExtensions")

        return CapabilityManifest(
            schemaVersion = schemaVersion,
            bundleId = bundleId,
            bundleName = bundleName,
            version = version,
            minPatcherEngineVersion = minEngine,
            targetPackages = targetPackages,
            capabilities = capabilities,
            patches = patches,
            runtimeExtensions = runtimeExtensions,
        )
    }

    private fun JsonValue.Obj.requireInt(field: String): Int {
        val value = entries[field] as? JsonValue.Num
            ?: throw IllegalArgumentException("Missing or non-numeric field '$field' in Capability Manifest")
        return value.asInt()
    }

    private fun JsonValue.Obj.optionalInt(field: String): Int? {
        val value = entries[field] ?: return null
        if (value is JsonValue.Null) return null
        return (value as? JsonValue.Num)?.asInt()
            ?: throw IllegalArgumentException("Field '$field' must be an integer")
    }

    private fun JsonValue.Obj.requireNonBlankString(field: String): String {
        val value = (entries[field] as? JsonValue.Str)?.value
            ?: throw IllegalArgumentException("Missing or non-string field '$field' in Capability Manifest")
        require(value.isNotBlank()) { "Field '$field' in Capability Manifest must not be blank" }
        return value
    }

    private fun JsonValue.Obj.optionalString(field: String): String? {
        val value = entries[field] ?: return null
        if (value is JsonValue.Null) return null
        return (value as? JsonValue.Str)?.value
            ?: throw IllegalArgumentException("Field '$field' must be a string")
    }

    private fun JsonValue.Obj.optionalObj(field: String): JsonValue.Obj? {
        val value = entries[field] ?: return null
        if (value is JsonValue.Null) return null
        return value as? JsonValue.Obj
            ?: throw IllegalArgumentException("Field '$field' must be a JSON object")
    }

    private fun JsonValue.Obj.optionalArray(field: String): List<JsonValue> {
        val value = entries[field] ?: return emptyList()
        if (value is JsonValue.Null) return emptyList()
        return (value as? JsonValue.Arr)?.items
            ?: throw IllegalArgumentException("Field '$field' must be a JSON array")
    }

    private fun JsonValue.Obj.optionalStringList(field: String): List<String> {
        return optionalArray(field).map { elem ->
            (elem as? JsonValue.Str)?.value
                ?: throw IllegalArgumentException("All elements of '$field' must be strings")
        }
    }
}
