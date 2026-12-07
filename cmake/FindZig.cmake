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

# FindZig.cmake
#
# Finds the Zig compiler.
#
# Sets:
#   Zig_FOUND
#   ZIG_EXECUTABLE   path to the zig binary
#   Zig_VERSION      output of "zig version"

find_program(ZIG_EXECUTABLE NAMES zig)

if(ZIG_EXECUTABLE)
  execute_process(
    COMMAND ${ZIG_EXECUTABLE} version OUTPUT_VARIABLE Zig_VERSION OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET
  )
endif()

mark_as_advanced(ZIG_EXECUTABLE)

# Zig's language and std change between releases, so any zig but a 0.17 release, older, newer or a
# development build, is treated as not found. That turns an auto option off instead of failing the
# configure or the build.
set(Zig_VERSION_SUPPORTED FALSE)
if(Zig_VERSION MATCHES "^0\\.17\\.[0-9]+$")
  set(Zig_VERSION_SUPPORTED TRUE)
endif()

if(NOT ZIG_EXECUTABLE)
  set(_zig_reason "no zig on the PATH (set ZIG_EXECUTABLE to use another)")
elseif(NOT Zig_VERSION)
  set(_zig_reason "${ZIG_EXECUTABLE} version gave no version")
else()
  set(_zig_reason "zig ${Zig_VERSION} is not a 0.17 release")
endif()

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(
  Zig
  REQUIRED_VARS ZIG_EXECUTABLE Zig_VERSION_SUPPORTED
  VERSION_VAR Zig_VERSION
  REASON_FAILURE_MESSAGE "${_zig_reason}"
)
unset(_zig_reason)
