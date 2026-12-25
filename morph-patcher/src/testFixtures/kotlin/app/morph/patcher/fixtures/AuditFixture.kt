package app.morph.patcher.fixtures

import app.morph.patcher.bundle.CapabilityManifestParser
import app.morph.patcher.bundle.BundleSignatureStatus
import app.morph.patcher.bundle.PatchBundleInspectionReport
import app.morph.patcher.engine.PatchedApkCandidate
import app.morph.patcher.engine.PatchedDexResult
import app.morph.patcher.engine.RuntimeExtensionPayload
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21c
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction35c
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableTypeReference
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import com.reandroid.arsc.chunk.xml.ResXmlElement
import java.io.ByteArrayInputStream
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** Copies an APK, replacing or adding [changes]; a null value removes the entry. The result is unsigned. */
fun rewriteApk(source: Path, output: Path, changes: Map<String, ByteArray?>): Path {
    val entries = LinkedHashMap<String, ByteArray?>(readZip(source)).apply { putAll(changes) }
    ZipOutputStream(Files.newOutputStream(output)).use { zip ->
        for ((name, bytes) in entries) {
            if (bytes == null) continue
            zip.putNextEntry(ZipEntry(name))
            zip.write(bytes)
            zip.closeEntry()
        }
    }
    return output
}

fun editManifest(apk: Path, edit: (AndroidManifestBlock) -> Unit): ByteArray {
    val manifest = AndroidManifestBlock.load(ByteArrayInputStream(readZip(apk).getValue("AndroidManifest.xml")))
    edit(manifest)
    manifest.refresh()
    return manifest.bytes
}

const val ATTR_NAME_ID = 0x01010003
const val ATTR_EXPORTED_ID = 0x01010010

fun AndroidManifestBlock.addPermission(name: String) {
    manifestElement.newElement("uses-permission")
        .getOrCreateAndroidAttribute("name", ATTR_NAME_ID).setValueAsString(name)
}

fun AndroidManifestBlock.addComponent(tag: String, name: String, exported: Boolean?): ResXmlElement {
    val element = getOrCreateApplicationElement().newElement(tag)
    element.getOrCreateAndroidAttribute("name", ATTR_NAME_ID).setValueAsString(name)
    if (exported != null) element.getOrCreateAndroidAttribute("exported", ATTR_EXPORTED_ID).setValueAsBoolean(exported)
    return element
}

/** Builds the candidate the session would hand to the Security Audit, for artifacts no Patch can produce. */
fun auditCandidate(
    target: Path,
    candidate: Path,
    spec: PatchBundleSpec,
    runtimeExtensions: Map<String, ByteArray> = spec.runtimeExtensions,
): PatchedApkCandidate = PatchedApkCandidate(
    targetApk = target,
    candidateApk = candidate,
    targetPackage = TARGET_PACKAGE,
    bundle = PatchBundleInspectionReport(
        bundlePath = target,
        signatureStatus = BundleSignatureStatus.VERIFIED,
        signerKeyId = null,
        signerPublicKeyHex = null,
        signerFingerprintSha256 = null,
        archiveDigestSha256 = "",
        entryCount = 0,
        totalCompressedBytes = 0,
        totalUncompressedBytes = 0,
        entries = emptyList(),
        manifest = CapabilityManifestParser.parse(spec.manifestJson()),
    ),
    appliedPatchIds = spec.patchIds,
    runtimeExtensions = runtimeExtensions.map { RuntimeExtensionPayload(it.key, it.value) },
    dexChanges = PatchedDexResult(emptyMap(), emptyList(), emptyList(), emptyList()),
    unsignedBundle = false,
)

/** A `.mre` DEX with one class whose `check()` runs [instructions]. */
fun extensionDex(vararg instructions: Instruction, descriptor: String = EXTENSION_CLASS): ByteArray =
    writeDex(dexClass(descriptor, instructions.toList() + returnBoolean(false)))

fun constString(value: String): Instruction =
    ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference(value))

/** `invoke-static {}` of [owner]->[name]; only the reference matters to a static audit. */
fun invoke(owner: String, name: String, returnType: String = "V"): Instruction = ImmutableInstruction35c(
    Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, ImmutableMethodReference(owner, name, emptyList(), returnType),
)

fun newInstanceOf(type: String): Instruction =
    ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference(type))

/** Builds a real AArch64 shared object with clang and lld, so the audit and REA read linker output. */
fun buildSharedObject(
    directory: Path,
    name: String,
    constructor: Boolean = false,
    needed: String? = null,
    runpath: String? = null,
    rpath: String? = null,
): Path {
    Files.createDirectories(directory)
    fun clang(vararg args: String) {
        val log = directory.resolve("$name.log").toFile()
        val process = ProcessBuilder(
            listOf("clang", "--target=aarch64-linux-android26", "-fuse-ld=lld", "-nostdlib", "-shared", "-fPIC") + args,
        ).directory(directory.toFile()).redirectErrorStream(true).redirectOutput(log).start()
        check(process.waitFor() == 0) { "clang failed: ${log.readText()}" }
    }
    val source = directory.resolve("$name.c")
    Files.writeString(
        source,
        "int ${name}_value(void) { return 1; }\n" +
            if (constructor) "__attribute__((constructor)) static void start(void) { ${name}_value(); }\n" else "",
    )
    val args = mutableListOf(source.toString(), "-o", directory.resolve("lib$name.so").toString(), "-Wl,-soname,lib$name.so")
    if (needed != null) {
        val stub = directory.resolve("stub.c")
        Files.writeString(stub, "int stub(void) { return 0; }\n")
        clang(stub.toString(), "-o", directory.resolve(needed).toString(), "-Wl,-soname,$needed")
        args += listOf("-Wl,--no-as-needed", directory.resolve(needed).toString())
    }
    if (runpath != null) args += listOf("-Wl,-rpath,$runpath", "-Wl,--enable-new-dtags")
    if (rpath != null) args += listOf("-Wl,-rpath,$rpath", "-Wl,--disable-new-dtags")
    clang(*args.toTypedArray())
    return directory.resolve("lib$name.so")
}
