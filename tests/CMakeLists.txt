# Native target programs used by the tests.
add_executable(xxdebug_target_threads targets/threads.c)
add_executable(xxdebug_target_spin targets/spin.c)
add_executable(xxdebug_target_faults targets/faults.c)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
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
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_compile_definitions(xxdebug_tests PRIVATE _POSIX_C_SOURCE=200809L)
    target_link_libraries(xxdebug_tests PRIVATE Threads::Threads)
endif()

add_test(NAME xxdebug_tests
    COMMAND xxdebug_tests
        "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/bin"
        $<TARGET_FILE:xxdebug_target_threads>
        $<TARGET_FILE:xxdebug_target_spin>
        $<TARGET_FILE:xxdebug_target_faults>)
set_tests_properties(xxdebug_tests PROPERTIES TIMEOUT 300)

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
