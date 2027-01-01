cmake_minimum_required(VERSION 3.21)

project(PacketPulse VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)

# CLion: add -DCMAKE_PREFIX_PATH=C:/Qt/<version>/mingw_64
find_package(Qt6 REQUIRED COMPONENTS Core Gui Widgets Sql)

set(PP_HEADERS
    include/core/Packet.h
    include/core/Device.h
    include/core/SimulationConfig.h
    include/core/DoublyLinkedList.h
    include/core/AVLTree.h
    include/core/TrafficSimulator.h
    include/core/RuleEngine.h
    include/db/DatabaseManager.h
    include/ui/ThemeManager.h
    include/ui/MainWindow.h
)

set(PP_SOURCES
    src/main.cpp
    src/core/TrafficSimulator.cpp
    src/core/RuleEngine.cpp
    src/db/DatabaseManager.cpp
    src/ui/ThemeManager.cpp
    src/ui/MainWindow.cpp
)

# WIN32 = no console window
add_executable(PacketPulse WIN32
    ${PP_SOURCES}
    ${PP_HEADERS}
    resources/resources.qrc
)

target_include_directories(PacketPulse PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)

target_link_libraries(PacketPulse PRIVATE
    Qt6::Core
    Qt6::Gui
    Qt6::Widgets
    Qt6::Sql
)

if(MSVC)
    target_compile_options(PacketPulse PRIVATE /W4 /utf-8)
else()
    target_compile_options(PacketPulse PRIVATE -Wall -Wextra)
endif()

# copy sql files next to the exe
add_custom_command(TARGET PacketPulse POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory
            ${CMAKE_CURRENT_SOURCE_DIR}/sql $<TARGET_FILE_DIR:PacketPulse>/sql
    COMMENT "Copying sql/ next to PacketPulse.exe")

# Windows: bundle Qt DLLs so the exe runs outside CLion
if(WIN32)
    option(PP_RUN_WINDEPLOYQT "Run windeployqt after build" ON)
    set(PP_MYSQL_DIR "C:/Program Files/MySQL/MySQL Server 8.4" CACHE PATH "MySQL Server folder (has lib/libmysql.dll)")

    get_target_property(_qmake Qt6::qmake IMPORTED_LOCATION)
    get_filename_component(_qt_bin "${_qmake}" DIRECTORY)
    find_program(WINDEPLOYQT_EXE windeployqt HINTS "${_qt_bin}")

    if(PP_RUN_WINDEPLOYQT AND WINDEPLOYQT_EXE)
        add_custom_command(TARGET PacketPulse POST_BUILD
            COMMAND "${WINDEPLOYQT_EXE}" --no-translations --no-system-d3d-compiler
                    --no-opengl-sw "$<TARGET_FILE:PacketPulse>"
            COMMENT "windeployqt: copying Qt DLLs and plugins")
    endif()

    # client lib for the QMYSQL plugin
    foreach(_dll libmysql.dll)
        if(EXISTS "${PP_MYSQL_DIR}/lib/${_dll}")
            add_custom_command(TARGET PacketPulse POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                        "${PP_MYSQL_DIR}/lib/${_dll}" $<TARGET_FILE_DIR:PacketPulse>
                COMMENT "Copying ${_dll}")
        endif()
    endforeach()
    # libmysql needs OpenSSL 3 dlls
    file(GLOB _ssl_dlls "${PP_MYSQL_DIR}/bin/libssl-3-x64.dll" "${PP_MYSQL_DIR}/bin/libcrypto-3-x64.dll")
    foreach(_dll ${_ssl_dlls})
        add_custom_command(TARGET PacketPulse POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different "${_dll}" $<TARGET_FILE_DIR:PacketPulse>)
    endforeach()
endif()
