#######################
#
#  Licensed to the Apache Software Foundation (ASF) under one or more contributor license
#  agreements.  See the NOTICE file distributed with this work for additional information regarding
#  copyright ownership.  The ASF licenses this file to you under the Apache License, Version 2.0
#  (the "License"); you may not use this file except in compliance with the License.  You may obtain
#  a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software distributed under the License
#  is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
#  or implied. See the License for the specific language governing permissions and limitations under
#  the License.
#
#######################

project(zig_dsl)

set(ZIG_DSL_ABI_ZIG ${CMAKE_CURRENT_BINARY_DIR}/zig_dsl_abi.zig)
set(ZIG_DSL_ENGINE_OBJ ${CMAKE_CURRENT_BINARY_DIR}/zig_dsl_engine${CMAKE_CXX_OUTPUT_EXTENSION})
set(ZIG_DSL_ENGINE_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/engine.zig
    ${CMAKE_CURRENT_SOURCE_DIR}/cast.zig
    ${CMAKE_CURRENT_SOURCE_DIR}/interp.zig
    ${CMAKE_CURRENT_SOURCE_DIR}/plan.zig
    ${CMAKE_CURRENT_SOURCE_DIR}/ts_host.zig
    ${CMAKE_CURRENT_SOURCE_DIR}/loader.zig
    ${CMAKE_CURRENT_SOURCE_DIR}/overridable.zig
    ${CMAKE_CURRENT_SOURCE_DIR}/regex.zig
    ${CMAKE_CURRENT_SOURCE_DIR}/cookie.zig
    ${CMAKE_CURRENT_SOURCE_DIR}/file_check.zig
    ${CMAKE_CURRENT_SOURCE_DIR}/query.zig
)

# Rules match patterns with PCRE2, which the loader calls directly so that zig_dsl_check and the
# unit tests compile patterns as the plugin does.
set(ZIG_DSL_PCRE2_ARGS -lc -lpcre2-8)
foreach(dir ${PCRE2_LIBRARY_DIRS})
  list(APPEND ZIG_DSL_PCRE2_ARGS -L${dir})
endforeach()

# Keep Zig's caches inside the build tree so a build never writes to the user's home directory.
set(ZIG_DSL_CACHE_ARGS --cache-dir ${CMAKE_CURRENT_BINARY_DIR}/zig-cache --global-cache-dir
    ${CMAKE_BINARY_DIR}/zig-global-cache
)

# Zig compiles for the build host unless told otherwise, so a cross-compiled ATS must name the
# target, as a Zig triple such as aarch64-linux-gnu or x86_64-freebsd.
set(ZIG_DSL_TARGET "" CACHE STRING "Zig target triple for zig_dsl; empty builds for this host")

# Before glibc 2.34, the startup file crt1.o needs __libc_csu_init from libc_nonshared.a, which
# the system's libc.so linker script adds. Zig linking with the system's startup files can miss
# it, as on Rocky Linux 8, so there the host's glibc version is named: Zig then links its own
# startup files and libc_nonshared.a for that version.
set(ZIG_DSL_HOST_ARGS "")
if(CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux")
  execute_process(
    COMMAND getconf GNU_LIBC_VERSION
    OUTPUT_VARIABLE _zig_dsl_glibc OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET
    RESULT_VARIABLE _zig_dsl_glibc_result
  )
  if(_zig_dsl_glibc_result EQUAL 0 AND _zig_dsl_glibc MATCHES "^glibc ([0-9]+\\.[0-9]+)")
    if(CMAKE_MATCH_1 VERSION_LESS 2.34)
      set(ZIG_DSL_HOST_ARGS -target native-native-gnu.${CMAKE_MATCH_1})
    endif()
  endif()
endif()

if(ZIG_DSL_TARGET)
  set(ZIG_DSL_TARGET_ARGS -target ${ZIG_DSL_TARGET})
elseif(CMAKE_CROSSCOMPILING)
  message(
    FATAL_ERROR "zig_dsl: set ZIG_DSL_TARGET to the Zig target triple of ${CMAKE_SYSTEM_NAME} ${CMAKE_SYSTEM_PROCESSOR}"
  )
else()
  set(ZIG_DSL_TARGET_ARGS ${ZIG_DSL_HOST_ARGS})
endif()

# Safety checks stay on outside Debug builds: the engine depends on them to turn a bug into a
# clean abort instead of memory corruption.
set(ZIG_DSL_OPTIMIZE $<IF:$<CONFIG:Debug>,Debug,ReleaseSafe>)

# Zig 0.17 has no @cImport. Translating the ABI header lets engine.zig check its exports
# against the declarations the C++ glue compiles with. The translation is written beside the
# output and renamed, so a failed one never leaves a partial file a later build takes as current.
add_custom_command(
  OUTPUT ${ZIG_DSL_ABI_ZIG}
  COMMAND
    ${ZIG_EXECUTABLE} translate-c -lc ${ZIG_DSL_TARGET_ARGS} ${ZIG_DSL_CACHE_ARGS}
    ${CMAKE_CURRENT_SOURCE_DIR}/zig_dsl_abi.h > ${ZIG_DSL_ABI_ZIG}.tmp
  COMMAND ${CMAKE_COMMAND} -E rename ${ZIG_DSL_ABI_ZIG}.tmp ${ZIG_DSL_ABI_ZIG}
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/zig_dsl_abi.h
  COMMENT "Translating zig_dsl_abi.h for Zig"
)

# compiler-rt is bundled into the object because the plugin is linked by the C++ toolchain,
# which does not know about Zig's runtime helpers. Zig targets the build host's CPU by default;
# baseline keeps the plugin runnable on the same machines as the rest of ATS.
add_custom_command(
  OUTPUT ${ZIG_DSL_ENGINE_OBJ}
  COMMAND
    ${ZIG_EXECUTABLE} build-obj -fPIC -fcompiler-rt -lc ${ZIG_DSL_TARGET_ARGS} -mcpu=baseline -O ${ZIG_DSL_OPTIMIZE}
    ${ZIG_DSL_CACHE_ARGS} --dep abi -Mroot=${CMAKE_CURRENT_SOURCE_DIR}/engine.zig -Mabi=${ZIG_DSL_ABI_ZIG}
    -femit-bin=${ZIG_DSL_ENGINE_OBJ}
  DEPENDS ${ZIG_DSL_ENGINE_SOURCES} ${ZIG_DSL_ABI_ZIG}
  COMMENT "Building zig_dsl engine with Zig"
)
set_source_files_properties(${ZIG_DSL_ENGINE_OBJ} PROPERTIES EXTERNAL_OBJECT TRUE GENERATED TRUE)

add_atsplugin(zig_dsl zig_dsl_glue.cc ${ZIG_DSL_ENGINE_OBJ})
target_link_libraries(zig_dsl PRIVATE PkgConfig::PCRE2 OpenSSL::SSL)
# ats.geoDb, as header_rewrite's GEO, needs libmaxminddb; without it, rules
# that declare a database fail to load.
if(maxminddb_FOUND)
  target_compile_definitions(zig_dsl PRIVATE ZIG_DSL_HAS_MAXMINDDB=1)
  target_link_libraries(zig_dsl PRIVATE maxminddb::maxminddb)
endif()

# Zig's ELF objects carry no .note.GNU-stack section, so without this the linker marks the plugin
# as needing an executable stack, and glibc refuses to dlopen it. Other formats have no such
# marking, and their linkers reject -z.
if(CMAKE_EXECUTABLE_FORMAT STREQUAL "ELF")
  target_link_options(zig_dsl PRIVATE LINKER:-z,noexecstack)
endif()

verify_remap_plugin(zig_dsl)
verify_global_plugin(zig_dsl)

# zig_dsl_check runs the plugin's loader on rules files, so they can be checked before a reload.
set(ZIG_DSL_CHECK ${CMAKE_CURRENT_BINARY_DIR}/zig_dsl_check)
add_custom_command(
  OUTPUT ${ZIG_DSL_CHECK}
  COMMAND
    ${ZIG_EXECUTABLE} build-exe ${ZIG_DSL_TARGET_ARGS} -mcpu=baseline -O ${ZIG_DSL_OPTIMIZE} ${ZIG_DSL_PCRE2_ARGS}
    ${ZIG_DSL_CACHE_ARGS} -femit-bin=${ZIG_DSL_CHECK} ${CMAKE_CURRENT_SOURCE_DIR}/check.zig
  DEPENDS
    ${CMAKE_CURRENT_SOURCE_DIR}/check.zig ${CMAKE_CURRENT_SOURCE_DIR}/loader.zig ${CMAKE_CURRENT_SOURCE_DIR}/plan.zig
    ${CMAKE_CURRENT_SOURCE_DIR}/overridable.zig ${CMAKE_CURRENT_SOURCE_DIR}/regex.zig
    ${CMAKE_CURRENT_SOURCE_DIR}/cookie.zig ${CMAKE_CURRENT_SOURCE_DIR}/query.zig ${CMAKE_CURRENT_SOURCE_DIR}/cast.zig
  COMMENT "Building zig_dsl_check with Zig"
)
add_custom_target(zig_dsl_check_tool ALL DEPENDS ${ZIG_DSL_CHECK})
install(PROGRAMS ${ZIG_DSL_CHECK} DESTINATION ${CMAKE_INSTALL_BINDIR})

if(BUILD_TESTING)
  # Both modes run regardless of the build type: some bugs, such as reading a dead stack frame, only show
  # up once the optimizer reuses memory.
  foreach(mode Debug ReleaseSafe)
    add_test(
      NAME test_zig_dsl_engine_${mode}
      COMMAND
        ${ZIG_EXECUTABLE}
        test
        ${ZIG_DSL_HOST_ARGS}
        ${ZIG_DSL_PCRE2_ARGS}
        -O
        ${mode}
        ${ZIG_DSL_CACHE_ARGS}
        ${CMAKE_CURRENT_SOURCE_DIR}/tests.zig
    )
  endforeach()

  # overridable.zig is generated from core's list of overridable settings and checked in, so the checker works
  # without a running traffic_server; this fails when that list changes until the table is regenerated.
  add_test(
    NAME test_zig_dsl_overridable_current
    COMMAND
      ${ZIG_EXECUTABLE}
      run
      ${ZIG_DSL_CACHE_ARGS}
      ${CMAKE_CURRENT_SOURCE_DIR}/gen_overridable.zig
      --
      ${CMAKE_SOURCE_DIR}/include/proxy/http/OverridableConfigDefs.h
      ${CMAKE_SOURCE_DIR}/include/iocore/net/ConnectionTracker.h
      --check
      ${CMAKE_CURRENT_SOURCE_DIR}/overridable.zig
  )
  add_test(
    NAME test_zig_dsl_gen_overridable COMMAND ${ZIG_EXECUTABLE} test ${ZIG_DSL_CACHE_ARGS}
                                              ${CMAKE_CURRENT_SOURCE_DIR}/gen_overridable.zig
  )

  # A cross-compiled zig_dsl_check runs only on the target; the unit tests above run on this host.
  if(NOT CMAKE_CROSSCOMPILING)
    file(GLOB ZIG_DSL_EXAMPLES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/examples/*.zig)
    add_test(NAME test_zig_dsl_check_examples COMMAND ${ZIG_DSL_CHECK} -q ${ZIG_DSL_EXAMPLES})
    file(GLOB ZIG_DSL_GLOBAL_EXAMPLES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/examples/global/*.zig)
    add_test(NAME test_zig_dsl_check_global_examples COMMAND ${ZIG_DSL_CHECK} -q --global ${ZIG_DSL_GLOBAL_EXAMPLES})
    # The checker's own source is Zig but not a rules file, so the checker must reject it.
    add_test(NAME test_zig_dsl_check_rejects COMMAND ${ZIG_DSL_CHECK} -q ${CMAKE_CURRENT_SOURCE_DIR}/check.zig)
    set_tests_properties(
      test_zig_dsl_check_rejects PROPERTIES PASS_REGULAR_EXPRESSION "check.zig:[0-9]+:[0-9]+: error: "
    )
    # PASS_REGULAR_EXPRESSION ignores the exit status, so this run checks that it is a failure.
    add_test(NAME test_zig_dsl_check_rejects_status COMMAND ${ZIG_DSL_CHECK} -q ${CMAKE_CURRENT_SOURCE_DIR}/check.zig)
    set_tests_properties(test_zig_dsl_check_rejects_status PROPERTIES WILL_FAIL TRUE)
  endif()
endif()
