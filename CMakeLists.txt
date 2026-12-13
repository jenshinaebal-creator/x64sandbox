cmake_minimum_required(VERSION 3.20)
project(x64sandbox LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

find_package(Qt6 REQUIRED COMPONENTS Widgets Network Concurrent)
find_package(Threads REQUIRED)

# Static disassembly uses Capstone for the IDA-style listing. The Ghidra
# decompiler is an optional runtime dependency resolved by GhidraClient.
find_path(CAPSTONE_INCLUDE_DIR capstone/capstone.h)
find_library(CAPSTONE_LIBRARY NAMES capstone)
if(NOT CAPSTONE_INCLUDE_DIR OR NOT CAPSTONE_LIBRARY)
    message(FATAL_ERROR "capstone is required for the disassembly view "
                        "(install capstone or set CAPSTONE_INCLUDE_DIR/CAPSTONE_LIBRARY)")
endif()

# CLR metadata, signature and disassembly layer. Kept Qt-free so the report
# tool and the headless metadata tests can link it without the GUI.
add_library(clr_meta STATIC
    src/clr/metadata.cpp
    src/clr/signature.cpp
    src/clr/disasm.cpp
    src/clr/report.cpp
)
target_include_directories(clr_meta PUBLIC src)
if(MSVC)
    target_compile_options(clr_meta PRIVATE /W4 /permissive-)
else()
    target_compile_options(clr_meta PRIVATE -Wall -Wextra -Wno-unused-parameter -fno-exceptions)
endif()

add_library(clr_runtime STATIC
    src/clr/support.cpp
    src/clr/runtime.cpp
    src/clr/heap.cpp
    src/clr/interp.cpp
    src/clr/bcl.cpp
    src/clr/bcl_winforms.cpp
    src/clr/bcl_reflection.cpp
    src/clr/bcl_linq.cpp
    src/clr/bcl_io.cpp
    src/clr/bcl_threading.cpp
    src/clr/bcl_collections.cpp
    src/clr/bcl_assembly.cpp
    src/clr/bcl_text.cpp
    src/clr/bcl_buffer.cpp
    src/clr/bcl_console.cpp
    src/clr/pinvoke.cpp
    src/clr/decompile.cpp
)
target_include_directories(clr_runtime PUBLIC src)
target_link_libraries(clr_runtime PUBLIC clr_meta)
if(MSVC)
    target_compile_options(clr_runtime PRIVATE /W4 /permissive-)
else()
    target_compile_options(clr_runtime PRIVATE -Wall -Wextra -Wno-unused-parameter -fno-exceptions)
endif()

# Vendored Lua 5.4.7 built as one translation unit (see lua54_one.c). Kept in
# its own static target so the interpreter is linked exactly once and only the
# mod layer pays for it.
add_library(lua54 STATIC
    third_party/lua/lua54_one.c
)
target_include_directories(lua54 PUBLIC third_party/lua)
set_target_properties(lua54 PROPERTIES POSITION_INDEPENDENT_CODE ON)
if(MSVC)
    target_compile_definitions(lua54 PRIVATE LUA_BUILD_AS_DLL=0)
elseif(APPLE)
    target_compile_definitions(lua54 PRIVATE LUA_USE_MACOSX)
elseif(UNIX)
    target_compile_definitions(lua54 PRIVATE LUA_USE_LINUX)
endif()
if(UNIX)
    target_link_libraries(lua54 PUBLIC ${CMAKE_DL_LIBS})
endif()

# Qt-free Lua mod host: hook registry, safe-mode dispatch and the `emu` table.
# Deliberately separate from clr_runtime so the CLR interpreter never links the
# embedded scripting engine.
add_library(mods STATIC
    src/mods/mod_host.cpp
    src/mods/lua_api.cpp
)
target_include_directories(mods PUBLIC src third_party third_party/lua)
target_link_libraries(mods PUBLIC lua54)
if(MSVC)
    target_compile_options(mods PRIVATE /W4 /permissive-)
else()
    target_compile_options(mods PRIVATE -Wall -Wextra -Wno-unused-parameter -fno-exceptions)
endif()

add_executable(mdreport
    tools/mdreport.cpp
    src/pe/pe_loader.cpp
    src/common/memory.cpp
)
target_include_directories(mdreport PRIVATE src)
target_link_libraries(mdreport PRIVATE clr_meta)
if(MSVC)
    target_compile_options(mdreport PRIVATE /W4 /permissive-)
else()
    target_compile_options(mdreport PRIVATE -Wall -Wextra -Wno-unused-parameter -fno-exceptions)
endif()

add_executable(clr_tests
    tests/clr_metadata.cpp
    src/pe/pe_loader.cpp
    src/common/memory.cpp
)
target_include_directories(clr_tests PRIVATE src)
target_link_libraries(clr_tests PRIVATE clr_meta)
if(MSVC)
    target_compile_options(clr_tests PRIVATE /W4 /permissive- /EHs-c-)
else()
    target_compile_options(clr_tests PRIVATE -Wall -Wextra -Wno-unused-parameter -fno-exceptions)
endif()

add_executable(x64sandbox
    src/main.cpp
    src/common/memory.cpp
    src/cpu/cpu.cpp
    src/cpu/cpu_sse.cpp
    src/cpu/cpu_avx.cpp
    src/pe/pe_loader.cpp
    src/runtime/environment.cpp
    src/runtime/api.cpp
    src/runtime/api_handlers.cpp
    src/runtime/api_handlers2.cpp
    src/runtime/anti_vm.cpp
    src/runtime/machine.cpp
    src/gui/mainwindow.cpp
    src/gui/machine_worker.cpp
    src/gui/update_worker.cpp
    src/gui/theme.cpp
    src/gui/command_palette.cpp
    src/gui/ioc_panel.cpp
    src/gui/heatmap_widget.cpp
    src/gui/analysis_tab.cpp
    src/gui/memmap_tab.cpp
    src/gui/report.cpp
    src/gui/disasm_tab.cpp
    src/gui/registers_tab.cpp
    src/gui/strings_tab.cpp
    src/gui/memdump_tab.cpp
    src/gui/files_tab.cpp
    src/gui/apicalls_tab.cpp
    src/gui/hexview.cpp
    src/gui/console_tab.cpp
    src/ida/analysis.cpp
    src/ida/query.cpp
    src/ida/ghidra_client.cpp
    src/mcp/mcp_server.cpp
)

target_include_directories(x64sandbox PRIVATE src third_party third_party/lua ${CAPSTONE_INCLUDE_DIR})
target_link_libraries(x64sandbox PRIVATE Qt6::Widgets Qt6::Network Qt6::Concurrent
                      Threads::Threads clr_runtime mods ${CAPSTONE_LIBRARY})
target_compile_definitions(x64sandbox PRIVATE
    X64SANDBOX_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")

if(MSVC)
    target_compile_options(x64sandbox PRIVATE /W4 /permissive-)
else()
    target_compile_options(x64sandbox PRIVATE -Wall -Wextra -Wno-unused-parameter -fno-exceptions)
endif()

# Headless CPU regression suite: control flow, flags, high-byte registers,
# packed shifts, SSE4.2/BMI and x87 compare state.
add_executable(cpu_tests
    tests/cpu_control_flow.cpp
    src/common/memory.cpp
    src/cpu/cpu.cpp
    src/cpu/cpu_sse.cpp
    src/cpu/cpu_avx.cpp
)
target_include_directories(cpu_tests PRIVATE src)
if(MSVC)
    target_compile_options(cpu_tests PRIVATE /W4 /permissive- /EHs-c-)
else()
    target_compile_options(cpu_tests PRIVATE -Wall -Wextra -Wno-unused-parameter -fno-exceptions)
endif()

install(TARGETS x64sandbox RUNTIME DESTINATION bin)
