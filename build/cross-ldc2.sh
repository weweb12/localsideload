#!/bin/sh
base="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
win="$base/ldc-win/ldc2-1.34.0-windows-x64/lib"
exec "$base/ldc2-1.34.0-linux-x86_64/bin/ldc2" --link-internally "-L/LIBPATH:$win" "-L/LIBPATH:$win/mingw" "-L$win/ldc_rt.builtins.lib" "-L/alternatename:__chkstk=___chkstk_ms" "$@"
