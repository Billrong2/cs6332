#include <algorithm>
#include <iomanip>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

#include <elfio/elfio.hpp>
#include <elfio/elfio_dump.hpp>

using namespace ELFIO;

using RelaEntry = std::pair<Elf64_Addr, std::string>;

std::vector<RelaEntry> getRelaAddrs(const elfio& reader, const std::string& section_name) {
    std::vector<RelaEntry> rela_addrs;

    const Elf_Half sec_count = reader.sections.size();
    for (Elf_Half i = 0; i < sec_count; ++i) {
        section* sec = reader.sections[i];
        if (sec->get_name() != section_name) continue;

        const relocation_section_accessor relocations(reader, sec);
        for (Elf_Xword j = 0; j < relocations.get_entries_num(); ++j) {
            Elf64_Addr offset{};
            Elf64_Addr symbol_value{};
            std::string symbol_name;
            unsigned type{};
            Elf_Sxword addend{};
            Elf_Sxword calc_value{};

            relocations.get_entry(j, offset, symbol_value, symbol_name, type, addend, calc_value);
            rela_addrs.emplace_back(offset, symbol_name);
        }
    }

    return rela_addrs;
}

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cout << "Usage: tutorial <elf_file>" << std::endl;
        return 1;
    }

    // Create and load ELF reader
    elfio reader;
    if (!reader.load(argv[1])) {
        std::cout << "Can't find or process ELF file " << argv[1] << std::endl;
        return 2;
    }

    const std::string section_name = ".rela.plt";
    const auto rela_addrs = getRelaAddrs(reader, section_name);

    // Note: preserving original behavior (no empty-check before min/max)
    const auto min_it = std::min_element(
        rela_addrs.begin(), rela_addrs.end(),
        [](const RelaEntry& a, const RelaEntry& b) { return a.first < b.first; });

    const auto max_it = std::max_element(
        rela_addrs.begin(), rela_addrs.end(),
        [](const RelaEntry& a, const RelaEntry& b) { return a.first < b.first; });

    const auto widest_name_it = std::max_element(
        rela_addrs.begin(), rela_addrs.end(),
        [](const RelaEntry& a, const RelaEntry& b) { return a.second.length() < b.second.length(); });

    std::cout << "GOT range: "
              << std::setw(12) << std::setfill('0') << std::hex << min_it->first
              << " ~ "
              << std::setw(12) << std::setfill('0') << std::hex << max_it->first
              << "\n\n";

    std::cout << "Offset" << std::string(10, ' ') << "Symbol name" << "\n";
    std::cout << std::string(12 + 4 + static_cast<int>(widest_name_it->second.length()), '-') << "\n";

    for (const auto& [offset, name] : rela_addrs) {
        std::cout << std::setw(12) << std::setfill('0') << std::hex << offset
                  << std::string(4, ' ')
                  << name << "\n";
    }

    return 0;
}
