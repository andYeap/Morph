package app.morph.patcher.fixtures

import app.morph.patcher.api.MorphPatch
import app.morph.patcher.bundle.PatchBundleInspector
import com.android.tools.smali.dexlib2.iface.ClassDef
import java.lang.reflect.Modifier
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.reflect.KClass

/** Reads compiled classes and their nested classes from the test classpath, keyed by binary name. */
fun classBytes(vararg classes: KClass<*>): Map<String, ByteArray> {
    val found = sortedMapOf<String, ByteArray>()
    for (type in classes) {
        val location = Path.of(type.java.protectionDomain.codeSource.location.toURI())
        val stem = type.java.name.replace('.', '/')
        fun accepts(entry: String) =
            entry == "$stem.class" || (entry.startsWith("$stem$") && entry.endsWith(".class"))
        fun add(entry: String, bytes: ByteArray) {
            found[entry.removeSuffix(".class").replace('/', '.')] = bytes
        }
        if (Files.isDirectory(location)) {
            Files.list(location.resolve(stem).parent).use { files ->
                files.map { location.relativize(it).joinToString("/") to it }
                    .filter { accepts(it.first) }
                    .forEach { add(it.first, Files.readAllBytes(it.second)) }
            }
        } else {
            readZip(location).filterKeys(::accepts).forEach(::add)
        }
    }
    return found
}

/** `classes.dex` yang mendefinisikan [classNames]; fixture tidak pernah mengeksekusinya. */
fun patchClassesDex(classNames: Collection<String>, extra: List<ClassDef> = emptyList(), api: Int = 26): ByteArray =
    writeDex(*(classNames.map { dexClass("L${it.replace('.', '/')};") } + extra).toTypedArray(), api = api)

/** Indeks kelas patch: satu kelas Patch konkret per baris. */
fun patchClassIndex(patchClasses: Map<String, ByteArray>): ByteArray = patchClasses.keys.filter { name ->
    val type = Class.forName(name, false, PatchBundleSpec::class.java.classLoader)
    MorphPatch::class.java.isAssignableFrom(type) && !type.isInterface && !Modifier.isAbstract(type.modifiers)
}.sorted().joinToString("") { "$it\n" }.toByteArray()

data class PatchBundleSpec(
    val patchClasses: Map<String, ByteArray>,
    val patchIds: List<String>,
    val targetPackage: String? = "com.example.target",
    val pins: List<String> = emptyList(),
    val allowedVersions: List<String> = emptyList(),
    val runtimeExtensions: Map<String, ByteArray> = emptyMap(),
    val undeclaredEntries: Map<String, ByteArray> = emptyMap(),
    val allowedPermissions: List<String> = emptyList(),
    val allowedExportedComponents: List<String> = emptyList(),
    val allowedNativeLibraries: List<String> = emptyList(),
    val allowedNetworkHosts: List<String> = emptyList(),
    val allowedClassPrefixes: List<String> = listOf("com.example.extension"),
    val minPatcherEngineVersion: String = "0.1.0",
    /** Kelas tambahan di `classes.dex` milik bundel. */
    val extraDexClasses: List<ClassDef> = emptyList(),
    /** Defaults to one class per Runtime Extension. */
    val maxAddedClasses: Int? = null,
) {
    fun manifestJson(): String {
        fun array(items: List<String>) = items.joinToString(",", "[", "]") { "\"$it\"" }
        val targets = targetPackage?.let {
            """{"packageName":"$it","allowedVersions":${array(allowedVersions)},"sourceCertificatePins":${array(pins)}}"""
        }.orEmpty()
        return """
            {"schemaVersion":1,"bundleId":"fixture.bundle","version":"1.0.0",
             "minPatcherEngineVersion":"$minPatcherEngineVersion",
             "targetPackages":[$targets],
             "capabilities":{"maxAddedClasses":${maxAddedClasses ?: runtimeExtensions.size},
               "allowedClassPrefixes":${array(allowedClassPrefixes)},
               "allowedPermissions":${array(allowedPermissions)},
               "allowedExportedComponents":${array(allowedExportedComponents)},
               "allowedNativeLibraries":${array(allowedNativeLibraries)},
               "allowedNetworkHosts":${array(allowedNetworkHosts)}},
             "patches":[${patchIds.joinToString(",") { """{"id":"$it"}""" }}],
             "runtimeExtensions":${array(runtimeExtensions.keys.toList())}}
        """.trimIndent()
    }

    /** Writes the `.mrp`; signs it unless [secretSeed] is null. */
    fun writeTo(output: Path, secretSeed: ByteArray?): Path {
        Files.createDirectories(output.parent)
        ZipOutputStream(Files.newOutputStream(output)).use { zip ->
            fun put(name: String, bytes: ByteArray) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(bytes)
                zip.closeEntry()
            }
            val extras = runtimeExtensions + undeclaredEntries
            if ("manifest.json" !in extras) put("manifest.json", manifestJson().toByteArray())
            patchClasses.forEach { (name, bytes) -> put("${name.replace('.', '/')}.class", bytes) }
            if ("classes.dex" !in extras) put("classes.dex", patchClassesDex(patchClasses.keys, extraDexClasses))
            if ("patches.idx" !in extras) put("patches.idx", patchClassIndex(patchClasses))
            extras.forEach { (name, bytes) -> put(name, bytes) }
        }
        if (secretSeed != null) PatchBundleInspector.signBundle(output, secretSeed)
        return output
    }
}
