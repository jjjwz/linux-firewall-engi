cmake_minimum_required(VERSION 3.10)
project(MyFirewall)

set(CMAKE_CXX_STANDARD 17)

# 查找依赖库
find_library(PCAP_LIBRARY pcap)
find_library(MAXMINDDB_LIBRARY maxminddb)
find_package(Threads REQUIRED)

# 添加所有源文件
add_executable(MyFirewall 
    main.cpp
    firewall_state.cpp
    firewall_engine.cpp
    web_server.cpp
    nat_module.cpp 
)

# 链接依赖
target_link_libraries(MyFirewall 
    ${PCAP_LIBRARY} 
    ${MAXMINDDB_LIBRARY}
    Threads::Threads
)