#include <gtest/gtest.h>
#include <cstdio>
#include <string>
#include <tins/packet_writer.h>
#include <tins/ethernetII.h>
#include <tins/ip.h>
#include <tins/udp.h>
#include <tins/rawpdu.h>

using namespace Tins;

TEST(PacketWriterTest, CraftedPacketRecordLengths) {
    const std::string path = "packet_writer_test.pcap";
    const size_t expected_size = 60;
    {
        PacketWriter writer(path, DataLinkType<EthernetII>());
        EthernetII frame = EthernetII("ff:ff:ff:ff:ff:ff", "de:ad:be:ef:12:34")
            / IP("127.0.0.1", "127.0.0.1") / UDP(1234, 4321) / RawPDU("test");
        writer.write(frame);
    }
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_offline(path.c_str(), errbuf);
    ASSERT_TRUE(handle != 0) << errbuf;
    pcap_pkthdr* header;
    const u_char* data;
    ASSERT_EQ(1, pcap_next_ex(handle, &header, &data));
    EXPECT_EQ(expected_size, header->caplen);
    EXPECT_EQ(expected_size, header->len);
    pcap_close(handle);
    remove(path.c_str());
}
