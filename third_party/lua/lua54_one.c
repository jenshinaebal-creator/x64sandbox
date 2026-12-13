/*
** Lua 5.4.7 one-translation-unit build for the mod host.
**
** The standard distribution ships each core file as a separate translation
** unit. Compiling them through one TU keeps the vendored tree byte-identical
** to upstream while giving CMake a single C source. lprefix.h must be included
** first: it establishes _XOPEN_SOURCE/_LARGEFILE_SOURCE before any system
** header is pulled in by the units below.
**
** The standalone interpreter (lua.c) and compiler (luac.c) are intentionally
** absent — both define main(). Core, auxiliary library and the standard
** libraries are all present so luaL_openlibs works.
*/

#include "lprefix.h"

#include "lapi.c"
#include "lcode.c"
#include "lctype.c"
#include "ldebug.c"
#include "ldo.c"
#include "ldump.c"
#include "lfunc.c"
#include "lgc.c"
#include "llex.c"
#include "lmem.c"
#include "lobject.c"
#include "lopcodes.c"
#include "lparser.c"
#include "lstate.c"
#include "lstring.c"
#include "ltable.c"
#include "ltm.c"
#include "lundump.c"
#include "lvm.c"
#include "lzio.c"

#include "lauxlib.c"
#include "linit.c"
#include "lbaselib.c"
#include "lcorolib.c"
#include "ldblib.c"
#include "liolib.c"
#include "lmathlib.c"
#include "loslib.c"
#include "lstrlib.c"
#include "ltablib.c"
#include "lutf8lib.c"
#include "loadlib.c"
