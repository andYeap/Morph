package app.morph.patcher.config

import java.nio.file.Path

object MorphPaths {
    fun resolveConfigDir(
        userHome: Path = Path.of(System.getProperty("user.home") ?: "."),
        env: Map<String, String> = System.getenv(),
    ): Path {
        return resolveXdgBase(env["XDG_CONFIG_HOME"], userHome.resolve(".config")).resolve("morph")
    }

    fun resolveDataDir(
        userHome: Path = Path.of(System.getProperty("user.home") ?: "."),
        env: Map<String, String> = System.getenv(),
    ): Path {
        return resolveXdgBase(env["XDG_DATA_HOME"], userHome.resolve(".local/share")).resolve("morph")
    }

    fun resolveCacheDir(
        userHome: Path = Path.of(System.getProperty("user.home") ?: "."),
        env: Map<String, String> = System.getenv(),
    ): Path {
        return resolveXdgBase(env["XDG_CACHE_HOME"], userHome.resolve(".cache")).resolve("morph")
    }

    private fun resolveXdgBase(envValue: String?, fallback: Path): Path {
        return envValue
            ?.takeIf { it.isNotBlank() }
            ?.let { Path.of(it) }
            ?: fallback
    }
}
