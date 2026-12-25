package com.liebreichsoftware.zeroleak.intellij;

import java.util.Locale;
import java.util.Set;

/**
 * Pure, testable filter determining which project files ZeroLeak inspects.
 * Supports all major source languages plus .env, .json, .yml, .sql, .csv, .md, .xml,
 * and config files while skipping build directories, binaries, lockfiles, and oversized files.
 */
public final class ZeroLeakFileFilter {

    /** 2 MiB ceiling to keep live editor typing latency strictly sub-millisecond. */
    public static final long MAX_SCANNABLE_BYTES = 2L * 1024L * 1024L;

    private static final Set<String> IGNORED_DIRECTORIES = Set.of(
            ".git",
            ".hg",
            ".svn",
            ".idea",
            ".gradle",
            ".mvn",
            ".venv",
            "venv",
            "__pycache__",
            "node_modules",
            "build",
            "target",
            "dist",
            "out",
            "bin",
            "obj",
            "vendor",
            "zeroleak-reports"
    );

    private static final Set<String> IGNORED_FILENAMES = Set.of(
            "package-lock.json",
            "yarn.lock",
            "pnpm-lock.yaml",
            "poetry.lock",
            "cargo.lock",
            "composer.lock",
            "gemfile.lock",
            "gradle.lockfile"
    );

    private static final Set<String> BINARY_EXTENSIONS = Set.of(
            "class", "jar", "war", "ear", "zip", "tar", "gz", "tgz", "7z", "rar",
            "png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "tiff", "psd",
            "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
            "woff", "woff2", "ttf", "otf", "eot",
            "mp3", "mp4", "wav", "mov", "avi", "mkv", "webm",
            "exe", "dll", "so", "dylib", "pyc", "pyo", "o", "a", "lib", "bin", "dat",
            "sqlite", "db", "keystore", "jks", "p12", "pfx"
    );

    private static final Set<String> SUPPORTED_TEXT_EXTENSIONS = Set.of(
            // Source code across all JetBrains IDEs
            "java", "kt", "kts", "groovy", "scala", "py", "pyi",
            "js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts",
            "go", "php", "phtml", "cs", "fs", "vb",
            "c", "h", "cc", "cpp", "cxx", "hpp", "hh", "hxx",
            "rs", "rb", "swift", "m", "mm", "dart", "lua", "r", "pl", "pm",
            "sh", "bash", "zsh", "fish", "ps1", "bat", "cmd",
            // Config, Infrastructure, Data & Docs
            "env", "json", "jsonc", "json5", "yml", "yaml", "toml", "ini", "cfg", "conf",
            "properties", "xml", "xsd", "xsl", "plist", "gradle",
            "sql", "psql", "ddl", "dml", "csv", "tsv",
            "md", "markdown", "mdx", "rst", "adoc", "txt", "log",
            "html", "htm", "css", "scss", "less", "vue", "svelte",
            "tf", "tfvars", "hcl", "nomad", "http", "rest", "graphql", "gql",
            "pem", "key", "pub", "crt", "cer"
    );

    private ZeroLeakFileFilter() {
    }

    public static boolean isScannable(String relativePath, long byteLength, boolean isBinaryFileType) {
        if (isBinaryFileType || relativePath == null || relativePath.isBlank()) {
            return false;
        }
        if (byteLength <= 0 || byteLength > MAX_SCANNABLE_BYTES) {
            return false;
        }

        String normalized = relativePath.replace('\\', '/');
        String[] segments = normalized.split("/");
        if (segments.length == 0) {
            return false;
        }

        // Skip ignored directories (all path segments except filename)
        for (int i = 0; i < segments.length - 1; i++) {
            String dir = segments[i].toLowerCase(Locale.ROOT);
            if (IGNORED_DIRECTORIES.contains(dir)) {
                return false;
            }
        }

        String fileName = segments[segments.length - 1];
        String lowerName = fileName.toLowerCase(Locale.ROOT);

        if (IGNORED_FILENAMES.contains(lowerName)) {
            return false;
        }
        // Never scan ZeroLeak's own exported GDPR Art. 32 reports
        if (lowerName.startsWith("zeroleak-jetbrains-gdpr-art32-")
                && (lowerName.endsWith(".csv") || lowerName.endsWith(".seal.json"))) {
            return false;
        }

        // Explicit support for .env and .env.* variants (e.g. .env.local, .env.production)
        if (lowerName.equals(".env") || lowerName.startsWith(".env.") || lowerName.endsWith(".env")) {
            return true;
        }
        if (lowerName.equals("dockerfile") || lowerName.startsWith("dockerfile.")
                || lowerName.equals("makefile") || lowerName.equals(".npmrc")
                || lowerName.equals(".pypirc") || lowerName.equals(".netrc")
                || lowerName.equals("credentials")) {
            return true;
        }

        int dotIdx = lowerName.lastIndexOf('.');
        if (dotIdx <= 0 || dotIdx == lowerName.length() - 1) {
            return false;
        }
        String ext = lowerName.substring(dotIdx + 1);
        if (BINARY_EXTENSIONS.contains(ext)) {
            return false;
        }
        return SUPPORTED_TEXT_EXTENSIONS.contains(ext);
    }
}
