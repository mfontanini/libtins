#include <gtest/gtest.h>
#include <cstdio>
#include <string>
#include <tins/packet_writer.h>
#include <tins/ethernetII.h>
#include <tins/ip.h>
#include <tins/udp.h>
#include <tins/rawpdu.h>
#include <tins/exceptions.h>

using namespace Tins;

#if TINS_IS_CXX11
TEST(PacketWriterTest, WriteAfterMoveThrows) {
    const std::string path = "packet_writer_test.pcap";
    PacketWriter writer(path, DataLinkType<EthernetII>());
    PacketWriter moved(std::move(writer));
    EthernetII frame = EthernetII("ff:ff:ff:ff:ff:ff", "de:ad:be:ef:12:34")
        / IP("127.0.0.1", "127.0.0.1") / UDP(1234, 4321) / RawPDU("test");
    EXPECT_NO_THROW(moved.write(frame));
    EXPECT_THROW(writer.write(frame), invalid_packet_writer);
    remove(path.c_str());
}
#endif
