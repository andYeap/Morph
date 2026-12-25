package app.morph.patcher.fixtures

import app.morph.patcher.keyring.TrustedKeyringStore
import com.android.apksig.ApkSigner
import com.android.apksig.KeyConfig
import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11n
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21c
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction31i
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import com.reandroid.apk.ApkModule
import com.reandroid.archive.ByteInputSource
import com.reandroid.arsc.chunk.TableBlock
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import com.reandroid.arsc.chunk.xml.ResXmlElement
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.Date
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

const val TARGET_PACKAGE: String = "com.example.target"
const val PREMIUM_CLASS: String = "La/b;"
const val MAIN_CLASS: String = "Lcom/example/target/Main;"
const val SECOND_DEX_CLASS: String = "Lcom/example/target/Second;"
const val EXTENSION_CLASS: String = "Lcom/example/extension/Helper;"

class DeveloperSigner(commonName: String = "Fixture Developer") {
    val privateKey: PrivateKey
    val certificate: X509Certificate
    val certificateSha256: String

    init {
        val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val subject = X500Name("CN=$commonName")
        val now = System.currentTimeMillis()
        privateKey = pair.private
        certificate = JcaX509CertificateConverter().getCertificate(
            JcaX509v3CertificateBuilder(
                subject, BigInteger.valueOf(now), Date(now - 86_400_000L), Date(now + 86_400_000L * 365), subject, pair.public,
            ).build(JcaContentSignerBuilder("SHA256withRSA").build(pair.private))
        )
        certificateSha256 = TrustedKeyringStore.sha256Hex(certificate.encoded)
    }

    fun sign(input: Path, output: Path) {
        val config = ApkSigner.SignerConfig.Builder("dev", KeyConfig.Jca(privateKey), listOf(certificate)).build()
        ApkSigner.Builder(listOf(config))
            .setInputApk(input.toFile())
            .setOutputApk(output.toFile())
            .setMinSdkVersion(26)
            .setV1SigningEnabled(false)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(true)
            .build()
            .sign()
    }
}

/** A class with one `public boolean check()` that runs [instructions]. */
fun dexClass(
    descriptor: String,
    instructions: List<Instruction> = returnBoolean(false),
    superclass: String = "Ljava/lang/Object;",
    nativeMethod: String? = null,
): ClassDef {
    val check = ImmutableMethod(
        descriptor, "check", emptyList(), "Z", AccessFlags.PUBLIC.value, null, null,
        ImmutableMethodImplementation(3, instructions, null, null),
    )
    val native = nativeMethod?.let {
        ImmutableMethod(
            descriptor, it, emptyList(), "V", AccessFlags.PUBLIC.value or AccessFlags.NATIVE.value, null, null, null,
        )
    }
    return ImmutableClassDef(
        descriptor, AccessFlags.PUBLIC.value, superclass, null, null, null, null, listOfNotNull(check, native),
    )
}

fun returnBoolean(value: Boolean): List<Instruction> = listOf(
    ImmutableInstruction11n(Opcode.CONST_4, 0, if (value) 1 else 0),
    ImmutableInstruction11x(Opcode.RETURN, 0),
)

fun writeDex(vararg classes: ClassDef, api: Int = 26): ByteArray {
    val store = MemoryDataStore()
    DexPool.writeTo(store, ImmutableDexFile(Opcodes.forApi(api), classes.toList()))
    return store.data.copyOf(store.size)
}

fun readDexClasses(dex: ByteArray): List<ClassDef> =
    DexBackedDexFile.fromInputStream(null, ByteArrayInputStream(dex)).classes.toList()

/** First instruction literal of `check()`: 1 when the method returns true. */
fun checkLiteral(classDef: ClassDef): Int {
    val first = classDef.methods.single { it.name == "check" }.implementation!!.instructions.first()
    return (first as com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction).narrowLiteral
}

fun readZip(path: Path): Map<String, ByteArray> = ZipFile(path.toFile()).use { zip ->
    zip.entries().asSequence().associate { it.name to zip.getInputStream(it).readBytes() }
}

/** Every class definition across all DEX entries, duplicates included. */
fun readApkClasses(entries: Map<String, ByteArray>): List<ClassDef> =
    entries.filterKeys { it.endsWith(".dex") }.toSortedMap().values.flatMap(::readDexClasses)

/** Minimal AArch64 ELF header, enough for alignment checks. */
val DUMMY_SO: ByteArray = ByteArray(128).also { so ->
    byteArrayOf(0x7f, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte(), 2, 1, 1).copyInto(so)
    so[16] = 3
    so[18] = 0xb7.toByte()
}

data class TargetApkSpec(
    val packageName: String = TARGET_PACKAGE,
    val versionName: String = "1.0.0",
    val splitName: String? = null,
    val extraEntries: Map<String, ByteArray> = mapOf("lib/arm64-v8a/libfixture.so" to DUMMY_SO),
) {
    fun writeTo(output: Path, signer: DeveloperSigner): Path {
        Files.createDirectories(output.parent)
        val module = ApkModule()
        module.setManifest(
            AndroidManifestBlock.empty().also {
                it.packageName = packageName
                it.versionCode = 1
                it.versionName = versionName
                it.minSdkVersion = 26
                if (splitName != null) it.setSplit(splitName, true)
                it.getOrCreateApplicationElement()
                // empty() leaves a placeholder root <x/>, which makes the document malformed.
                it.getElements("x").asSequence().toList().forEach { root -> (root as ResXmlElement).removeSelf() }
                it.refresh()
            }
        )
        if (splitName == null) {
            val table = TableBlock() // createEmpty() stays a null block and is written as zero bytes
            val resources = table.getOrCreatePackage(0x7f, packageName)
            resources.getOrCreate("", "string", "app_name").setValueAsString("Fixture")
            resources.getOrCreate("", "string", "premium_title").setValueAsString("Locked")
            resources.getOrCreate("-in", "string", "premium_title").setValueAsString("Terkunci")
            table.refresh()
            module.setTableBlock(table)

            val premiumTitleId = resources.getResource("string", "premium_title").resourceId
            val premiumCheck = dexClass(
                PREMIUM_CLASS,
                listOf(
                    ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("premium_check")),
                    ImmutableInstruction31i(Opcode.CONST, 1, premiumTitleId),
                    ImmutableInstruction11n(Opcode.CONST_4, 0, 0),
                    ImmutableInstruction11x(Opcode.RETURN, 0),
                ),
            )
            module.add(ByteInputSource(writeDex(premiumCheck, dexClass(MAIN_CLASS)), "classes.dex"))
            module.add(ByteInputSource(writeDex(dexClass(SECOND_DEX_CLASS)), "classes2.dex"))
        }
        for ((name, bytes) in extraEntries) {
            module.add(ByteInputSource(bytes, name).apply { method = ZipEntry.DEFLATED })
        }
        val unsigned = output.resolveSibling("${output.fileName}.unsigned")
        module.writeApk(unsigned.toFile())
        module.close()
        signer.sign(unsigned, output)
        Files.delete(unsigned)
        return output
    }
}

/** `.apks` with a base APK and an ABI split that carries the `.so`. */
fun writeSplitBundle(output: Path, signer: DeveloperSigner): Path {
    val dir = Files.createDirectories(output.resolveSibling("${output.fileName}.parts"))
    val base = TargetApkSpec(extraEntries = emptyMap()).writeTo(dir.resolve("base.apk"), signer)
    val abi = TargetApkSpec(splitName = "config.arm64_v8a").writeTo(dir.resolve("split_config.arm64_v8a.apk"), signer)
    ZipOutputStream(Files.newOutputStream(output)).use { zip ->
        for (part in listOf(base, abi)) {
            zip.putNextEntry(ZipEntry(part.fileName.toString()))
            Files.copy(part, zip)
            zip.closeEntry()
        }
    }
    return output
}
