[app]
title = Seed Scanner
package.name = seedscanner
package.domain = org.seedscanner
source.dir = .
source.include_exts = py
version = 1.0.0
requirements = python3,kivy,requests,mnemonic,bip-utils,base58,pynacl
orientation = portrait
fullscreen = 0
android.permissions = INTERNET,WRITE_EXTERNAL_STORAGE,READ_EXTERNAL_STORAGE
android.accept_sdk_license = True
android.build_tools_version = 34.0.0
android.skip_update = True

[buildozer]
log_level = 2
