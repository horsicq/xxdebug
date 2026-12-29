# Native target programs used by the tests.
add_executable(xxdebug_target_threads targets/threads.c)
add_executable(xxdebug_target_spin targets/spin.c)
add_executable(xxdebug_target_faults targets/faults.c)
if(UNIX)
    find_package(Threads REQUIRED)
    target_link_libraries(xxdebug_target_threads PRIVATE Threads::Threads)
endif()
# worker_marker is exported so the Windows test can find it in the image.
if(WIN32 AND NOT MSVC)
    set_target_properties(xxdebug_target_threads PROPERTIES
        LINK_FLAGS "-Wl,--export-all-symbols")
elseif(MSVC)
    set_target_properties(xxdebug_target_threads PROPERTIES
        LINK_FLAGS "/EXPORT:worker_marker")
endif()

add_executable(xxdebug_tests test_xxdebug.c)
target_link_libraries(xxdebug_tests PRIVATE xxdebug::xxdebug)
target_include_directories(xxdebug_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
if(UNIX)
    target_link_libraries(xxdebug_tests PRIVATE Threads::Threads)
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_compile_definitions(xxdebug_tests PRIVATE _POSIX_C_SOURCE=200809L)
endif()

set(_xxdebug_fixture_dir "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/bin")
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND XXDEBUG_WITH_NATIVE)
    # Native ELF fixtures must be executable even when the checkout lost the execute bits.
    set(_xxdebug_fixture_dir "${CMAKE_CURRENT_BINARY_DIR}/staged-fixtures")
    foreach(fixture IN ITEMS test.com test_mz.exe test_pe32.exe test_pe64.exe
            test_elf32 test_elf64 test_spin64 test_fault64)
        configure_file("fixtures/bin/${fixture}" "${_xxdebug_fixture_dir}/${fixture}" COPYONLY)
    endforeach()
    file(CHMOD "${_xxdebug_fixture_dir}/test_elf32" "${_xxdebug_fixture_dir}/test_elf64"
        PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
endif()

add_test(NAME xxdebug_tests
    COMMAND xxdebug_tests
        "${_xxdebug_fixture_dir}"
        $<TARGET_FILE:xxdebug_target_threads>
        $<TARGET_FILE:xxdebug_target_spin>
        $<TARGET_FILE:xxdebug_target_faults>)
set_tests_properties(xxdebug_tests PROPERTIES TIMEOUT 300)

if(XXDEBUG_WITH_EMUL)
    add_executable(xxdebug_arm_dll_callbacks_tests test_arm_dll_callbacks.c)
    target_link_libraries(xxdebug_arm_dll_callbacks_tests PRIVATE xxdebug::xxdebug)
    target_compile_features(xxdebug_arm_dll_callbacks_tests PRIVATE c_std_11)
    add_test(NAME xxdebug_arm_dll_callbacks COMMAND xxdebug_arm_dll_callbacks_tests)
    set_tests_properties(xxdebug_arm_dll_callbacks PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND XXDEBUG_WITH_NATIVE)
    add_executable(xxdebug_native_stdio_tests test_native_stdio.c)
    target_link_libraries(xxdebug_native_stdio_tests PRIVATE xxdebug::xxdebug Threads::Threads)
    target_compile_features(xxdebug_native_stdio_tests PRIVATE c_std_11)
    add_test(NAME xxdebug_native_stdio COMMAND xxdebug_native_stdio_tests)
    set_tests_properties(xxdebug_native_stdio PROPERTIES TIMEOUT 30)
endif()

# xx_io process-memory device (links xxfclib directly).
add_executable(xxdebug_ioproc_tests test_ioproc.c)
target_link_libraries(xxdebug_ioproc_tests PRIVATE xxfclib::xxfclib)
if(NOT WIN32)
    target_link_libraries(xxdebug_ioproc_tests PRIVATE m)
    target_compile_definitions(xxdebug_ioproc_tests PRIVATE _GNU_SOURCE
        _FILE_OFFSET_BITS=64)
endif()
add_test(NAME xxdebug_ioproc_tests COMMAND xxdebug_ioproc_tests)
set_tests_properties(xxdebug_ioproc_tests PROPERTIES TIMEOUT 60)

add_executable(xxdebug_symbol_tests test_symbols.c)
target_link_libraries(xxdebug_symbol_tests PRIVATE xxdebug::xxdebug)
add_test(NAME xxdebug_symbol_tests COMMAND xxdebug_symbol_tests)

if(XXDEBUG_BUILD_TOOLS AND XXDEBUG_WITH_EMUL)
    add_test(NAME xxdebug_cli_input
        COMMAND ${CMAKE_COMMAND} "-DCLI=$<TARGET_FILE:xxdebug_cli>"
            "-DFIXTURE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/bin/test.com"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/test_cli_input.cmake")
    set_tests_properties(xxdebug_cli_input PROPERTIES TIMEOUT 30)
endif()
