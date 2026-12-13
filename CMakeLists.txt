cmake_minimum_required(VERSION 3.20)
project(x64sandbox LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

find_package(Qt6 REQUIRED COMPONENTS Widgets Network)
find_package(Threads REQUIRED)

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
    src/clr/pinvoke.cpp
)
target_include_directories(clr_runtime PUBLIC src)
target_link_libraries(clr_runtime PUBLIC clr_meta)
if(MSVC)
    target_compile_options(clr_runtime PRIVATE /W4 /permissive-)
else()
    target_compile_options(clr_runtime PRIVATE -Wall -Wextra -Wno-unused-parameter -fno-exceptions)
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
    src/mcp/mcp_server.cpp
)

target_include_directories(x64sandbox PRIVATE src)
target_link_libraries(x64sandbox PRIVATE Qt6::Widgets Qt6::Network Threads::Threads clr_runtime)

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
