{
  'targets': [
    {
      'target_name': 'tvcrypto',
      'sources': [ 'binding.cc' ],
      # Plain N-API: no node-addon-api dependency, no extra includes.
      # N-API is ABI-stable, so one build loads in plain Node and in
      # Electron (verified on the Linux rig; Windows ships via
      # electron-rebuild — see package.json "rebuild:native").
      'variables': {
        # Root of the OpenSSL install used on Windows only, read from
        # the TV_OPENSSL_ROOT env var (a directory containing
        # lib/libcrypto.lib and include/openssl/evp.h). The node -p
        # expression FAILS the gyp step with a clear error naming the
        # variable when it is unset on Windows, so a missing install
        # can never silently fall back to linking electron.lib —
        # which exports NO OpenSSL symbols (GitHub Actions run #41:
        # LNK2001 for all 15 EVP/HMAC/RAND symbols). On Linux/macOS
        # the var is unused and may be empty.
        'openssl_root%': '<!(node -p "process.platform===\'win32\'&&!process.env.TV_OPENSSL_ROOT?(console.error(\'tvcrypto: TV_OPENSSL_ROOT is not set - set it to the OpenSSL install dir containing lib/libcrypto.lib\'),process.exit(1)):process.env.TV_OPENSSL_ROOT||\'\'")',
      },
      'cflags_cc': [ '-fvisibility=hidden', '-O2', '-Wall' ],
      'conditions': [
        [ 'OS=="linux"', {
          # Link the system OpenSSL explicitly: the .node's DT_NEEDED
          # libcrypto.so.3 is searched before the host's global scope,
          # so EVP calls bind to system OpenSSL 3.0 even when the host
          # (Electron/BoringSSL) exports its own EVP_* symbols.
          'libraries': [ '-lcrypto' ],
        }],
        [ 'OS=="win"', {
          # electron.lib exports NO OpenSSL symbols (run #41: LNK2001
          # for all 15 EVP/HMAC/RAND symbols), so link the STATIC
          # libcrypto from TV_OPENSSL_ROOT. Static = no DLL to ship:
          # the .node carries the crypto code inside it. Headers come
          # from <(openssl_root)/include (installed by the CI
          # "Install OpenSSL headers" step). A static libcrypto also
          # needs the system libs it references: ws2_32.lib (socket
          # BIOs) and bcrypt.lib (RAND via BCryptGenRandom) — both
          # evidenced in the static lib itself — plus crypt32.lib
          # per OpenSSL's static-link recipe. And the dynamic CRT
          # import libs: run #42 failed the link with 59x LNK2001
          # (fatal LNK1120) on __imp_ CRT symbols referenced FROM
          # libcrypto.lib objects (realloc, getenv, fopen/fread/
          # fwrite/fseek/ftell, _time64, _gmtime64_s, strtoul,
          # strcspn/strspn, __stdio_common_vsscanf,
          # _beginthreadex/_endthreadex, ...). The static lib was
          # built /MD, so its CRT calls are imports: ucrt.lib covers
          # the Universal CRT functions, msvcrt.lib covers
          # _beginthreadex/_endthreadex, and vcruntime.lib completes
          # the /MD trio. Without them the link fails with unresolved
          # externals even though there is no LNK2038 mismatch.
          'include_dirs': [ '<(openssl_root)/include' ],
          'libraries': [
            '<(openssl_root)/lib/libcrypto.lib',
            'ws2_32.lib',
            'bcrypt.lib',
            'crypt32.lib',
            'msvcrt.lib',
            'ucrt.lib',
            'vcruntime.lib',
          ],
        }],
      ],
    }
  ]
}
