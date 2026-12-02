{
  'targets': [
    {
      'target_name': 'tvcrypto',
      'sources': [ 'binding.cc' ],
      # Plain N-API: no node-addon-api dependency, no extra includes.
      # N-API is ABI-stable, so one build loads in plain Node and in
      # Electron (verified on the Linux rig; Windows ships via
      # electron-rebuild — see package.json "rebuild:native").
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
          # On Windows the symbols come from node.lib / electron.lib,
          # which re-export Node's bundled OpenSSL for native addons.
          # No extra library: electron-rebuild links those already.
        }],
      ],
    }
  ]
}
