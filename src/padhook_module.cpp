#include "padhook_internal.hpp"

namespace padhook
{
    namespace detail
    {

        extern "C" {
        typedef struct padhook_dynlib_dynsec
        {
            struct
            {
                unsigned long le_next;
                unsigned long le_prev;
            } list_entry;
            unsigned long sysvec;
            unsigned int refcount;
            unsigned long size;
            unsigned long symtab;
            unsigned long symtabsize;
            unsigned long strtab;
            unsigned long strtabsize;
            unsigned long pltrela;
            unsigned long pltrelasize;
            unsigned long rela;
            unsigned long relasize;
            unsigned long hash;
            unsigned long hashsize;
            unsigned long dynamic;
            unsigned long dynamicsize;
            unsigned long sce_comment;
            unsigned long sce_commentsize;
            unsigned long sce_dynlib;
            unsigned long sce_dynlibsize;
            unsigned long unknown1;
            unsigned long unknown1size;
            unsigned long buckets;
            unsigned long bucketssize;
            unsigned int nbuckets;
            unsigned long chains;
            unsigned long chainssize;
            unsigned int nchains;
            unsigned long unknown2[7];
        } padhook_dynlib_dynsec_t;

        typedef struct padhook_dynlib_obj
        {
            unsigned long next;
            unsigned long path;
            unsigned long unknown0[2];
            unsigned int refcount;
            unsigned long handle;
            unsigned long mapbase;
            unsigned long mapsize;
            unsigned long textsize;
            unsigned long database;
            unsigned long datasize;
            unsigned long unknown1;
            unsigned long unknown1size;
            unsigned long entry;
            unsigned long unknown2;
            unsigned long vaddrbase;
            unsigned int tlsindex;
            unsigned long tlsinit;
            unsigned long tlsinitsize;
            unsigned long tlssize;
            unsigned long tlsoffset;
            unsigned long tlsalign;
            unsigned long pltgot;
            unsigned long unknown3[6];
            unsigned long init;
            unsigned long fini;
            unsigned long eh_frame_hdr;
            unsigned long eh_frame_hdr_size;
            unsigned long eh_frame;
            unsigned long eh_frame_size;
            int status;
            int flags;
            unsigned long unknown4[5];
            unsigned long dynsec;
            unsigned long unknown5[6];
        } padhook_dynlib_obj_t;

        int kernel_dynlib_obj(int pid, unsigned int handle, padhook_dynlib_obj_t* obj);
        }

        static_assert(sizeof(padhook_dynlib_obj_t) == 0x180, "dynlib_obj layout");
        static_assert(offsetof(padhook_dynlib_obj_t, mapbase) == 0x30, "mapbase");
        static_assert(offsetof(padhook_dynlib_obj_t, mapsize) == 0x38, "mapsize");
        static_assert(offsetof(padhook_dynlib_obj_t, textsize) == 0x40, "textsize");
        static_assert(offsetof(padhook_dynlib_obj_t, database) == 0x48, "database");
        static_assert(offsetof(padhook_dynlib_obj_t, datasize) == 0x50, "datasize");
        static_assert(offsetof(padhook_dynlib_obj_t, dynsec) == 0x148, "dynsec");
        static_assert(sizeof(padhook_dynlib_dynsec_t) == 0x120, "dynlib_dynsec layout");
        static_assert(offsetof(padhook_dynlib_dynsec_t, symtab) == 0x28, "symtab");
        static_assert(offsetof(padhook_dynlib_dynsec_t, strtab) == 0x38, "strtab");
        static_assert(offsetof(padhook_dynlib_dynsec_t, pltrela) == 0x48, "pltrela");

        void log_dynlib_once(pid_t pid, uint32_t handle, const padhook_dynlib_obj_t& obj)
        {
            struct SeenModule
            {
                pid_t pid;
                uint32_t handle;
            };
            static SeenModule seen[16] = {};
            static size_t count;

            for (size_t i = 0; i < count; i++)
                if (seen[i].pid == pid && seen[i].handle == handle)
                    return;
            if (count < sizeof(seen) / sizeof(seen[0]))
            {
                seen[count].pid = pid;
                seen[count].handle = handle;
                count++;
            }

            logf(padhook::kInfo,
                 "dynlib: pid %d handle %#x mapbase=%#lx mapsize=%#lx "
                 "textsize=%#lx database=%#lx datasize=%#lx entry=%#lx pltgot=%#lx dynsec=%#lx",
                 (int)pid, handle, (unsigned long)obj.mapbase, (unsigned long)obj.mapsize, (unsigned long)obj.textsize, (unsigned long)obj.database, (unsigned long)obj.datasize, (unsigned long)obj.entry, (unsigned long)obj.pltgot, (unsigned long)obj.dynsec);
        }

        bool read_module(pid_t pid, uint32_t handle, ModuleInfo& out)
        {
            padhook_dynlib_obj_t obj = {};

            out = ModuleInfo();
            out.handle = handle;

            if (kernel_dynlib_obj(pid, handle, &obj) != 0)
            {
                logf(padhook::kWarn,
                     "module %#x in pid %d has no dynlib object "
                     "(kernel_dynlib_obj failed)",
                     handle, (int)pid);
                return false;
            }
            if (!obj.mapbase || !obj.mapsize)
            {
                logf(padhook::kWarn,
                     "module %#x in pid %d has no mapping (mapbase=%#lx "
                     "mapsize=%#lx)",
                     handle, (int)pid, (unsigned long)obj.mapbase, (unsigned long)obj.mapsize);
                return false;
            }

            log_dynlib_once(pid, handle, obj);
            out.base = (uintptr_t)obj.mapbase;
            out.mapsize = (uintptr_t)obj.mapsize;
            out.textsize = (uintptr_t)obj.textsize;
            out.database = (uintptr_t)obj.database;
            out.datasize = (uintptr_t)obj.datasize;
            out.entry = (uintptr_t)obj.entry;
            out.pltgot = (uintptr_t)obj.pltgot;
            out.dynsec = (uintptr_t)obj.dynsec;

            Elf64_Phdr text = {};
            text.p_type = PT_LOAD;
            text.p_flags = PF_R | PF_X;
            text.p_vaddr = 0;
            text.p_memsz = out.textsize;
            text.p_filesz = out.textsize;
            out.phdrs.push_back(text);

            if (out.database && out.datasize)
            {
                Elf64_Phdr data = {};
                data.p_type = PT_LOAD;
                data.p_flags = PF_R | PF_W;
                data.p_vaddr = out.database >= out.base ? out.database - out.base : 0;
                data.p_memsz = out.datasize;
                data.p_filesz = out.datasize;
                out.phdrs.push_back(data);
            }

            if (!out.textsize && !out.datasize)
            {
                logf(padhook::kWarn,
                     "module %#x in pid %d has no text or data "
                     "(textsize=%#lx datasize=%#lx)",
                     handle, (int)pid, (unsigned long)out.textsize, (unsigned long)out.datasize);
                return false;
            }
            return true;
        }

        bool find_module(pid_t pid, const char* name, ModuleInfo& out)
        {
            uint32_t handle = 0;
            if (kernel_dynlib_handle(pid, name, &handle) != 0 || handle == 0)
                return false;
            return read_module(pid, handle, out);
        }

        bool find_eboot_module(pid_t pid, ModuleInfo& out)
        {
            if (read_module(pid, 0, out))
                return true;
            return find_module(pid, "eboot.bin", out);
        }

        const Elf64_Phdr* find_segment(const ModuleInfo& module, uint32_t type)
        {
            for (const Elf64_Phdr& phdr : module.phdrs)
                if (phdr.p_type == type)
                    return &phdr;
            return nullptr;
        }

        struct DynamicInfo
        {
            uintptr_t strtab = 0;
            uintptr_t symtab = 0;
            uintptr_t jmprel = 0;
            uintptr_t rela = 0;
            uintptr_t hash = 0;
            uintptr_t gnu_hash = 0;
            size_t strsz = 0;
            size_t symsize = 0;
            size_t pltrelsz = 0;
            size_t relasz = 0;
            size_t syment = sizeof(Elf64_Sym);
        };

        constexpr size_t kMaxTableBytes = 16u * 1024u * 1024u;

        uintptr_t module_span(const ModuleInfo& module)
        {
            uintptr_t end = 0;
            for (const Elf64_Phdr& phdr : module.phdrs)
            {
                if (phdr.p_type != PT_LOAD)
                    continue;
                uintptr_t candidate = (uintptr_t)phdr.p_vaddr + (uintptr_t)phdr.p_memsz;
                if (candidate > end)
                    end = candidate;
            }
            return end;
        }

        uintptr_t relocate(const ModuleInfo& module, uint64_t value)
        {
            uintptr_t span = module_span(module);
            if (value >= module.base && value - module.base < span)
                return (uintptr_t)value;
            return module.base + (uintptr_t)value;
        }

        bool read_dynamic(pid_t pid, const ModuleInfo& module, DynamicInfo& out)
        {
            out = DynamicInfo();

            if (module.dynsec)
            {
                padhook_dynlib_dynsec_t dynsec = {};

                if (kernel_copyout((intptr_t)module.dynsec, &dynsec, sizeof(dynsec)) != 0)
                {
                    logf(padhook::kWarn, "dynamic: cannot read the dynsec of module %#x", module.handle);
                    return false;
                }

                out.symtab = dynsec.symtab;
                out.symsize = dynsec.symtabsize;
                out.strtab = dynsec.strtab;
                out.strsz = dynsec.strtabsize;
                out.jmprel = dynsec.pltrela;
                out.pltrelsz = dynsec.pltrelasize;
                out.rela = dynsec.rela;
                out.relasz = dynsec.relasize;
                out.hash = dynsec.hash;

                if (!out.symtab || !out.strtab || !out.strsz)
                {
                    logf(padhook::kWarn,
                         "dynamic: module %#x has an empty dynsec "
                         "(symtab=%#lx/%zu strtab=%#lx/%zu)",
                         module.handle, (unsigned long)out.symtab, out.symsize, (unsigned long)out.strtab, out.strsz);
                    return false;
                }
                if (out.symsize > kMaxTableBytes || out.strsz > kMaxTableBytes || out.pltrelsz > kMaxTableBytes)
                {
                    logf(padhook::kWarn,
                         "dynamic: module %#x has oversized tables "
                         "(sym=%zu str=%zu pltrel=%zu)",
                         module.handle, out.symsize, out.strsz, out.pltrelsz);
                    return false;
                }
                return true;
            }

            const Elf64_Phdr* dynamic = find_segment(module, PT_DYNAMIC);
            if (!dynamic)
                return false;

            size_t size = (size_t)dynamic->p_memsz;
            if (size < sizeof(Elf64_Dyn) || size > 0x8000)
                return false;

            std::vector<uint8_t> raw;
            if (!read_blob(pid, module.base + dynamic->p_vaddr, size, raw))
                return false;

            const Elf64_Dyn* dyn = reinterpret_cast<const Elf64_Dyn*>(raw.data());
            size_t entries = size / sizeof(Elf64_Dyn);

            for (size_t i = 0; i < entries; i++)
            {
                if (dyn[i].d_tag == DT_NULL)
                    break;
                switch (dyn[i].d_tag)
                {
                    case DT_STRTAB:
                        out.strtab = relocate(module, dyn[i].d_un.d_ptr);
                        break;
                    case DT_SYMTAB:
                        out.symtab = relocate(module, dyn[i].d_un.d_ptr);
                        break;
                    case DT_JMPREL:
                        out.jmprel = relocate(module, dyn[i].d_un.d_ptr);
                        break;
                    case DT_RELA:
                        out.rela = relocate(module, dyn[i].d_un.d_ptr);
                        break;
                    case DT_HASH:
                        out.hash = relocate(module, dyn[i].d_un.d_ptr);
                        break;
                    case kDtGnuHash:
                        out.gnu_hash = relocate(module, dyn[i].d_un.d_ptr);
                        break;
                    case DT_STRSZ:
                        out.strsz = (size_t)dyn[i].d_un.d_val;
                        break;
                    case DT_PLTRELSZ:
                        out.pltrelsz = (size_t)dyn[i].d_un.d_val;
                        break;
                    case DT_RELASZ:
                        out.relasz = (size_t)dyn[i].d_un.d_val;
                        break;
                    case DT_SYMENT:
                        if (dyn[i].d_un.d_val >= sizeof(Elf64_Sym))
                            out.syment = (size_t)dyn[i].d_un.d_val;
                        break;
                    default:
                        break;
                }
            }
            return out.strtab != 0 && out.symtab != 0;
        }

        bool gnu_hash_symbol_count(pid_t pid, uintptr_t header, size_t& out)
        {
            uint32_t info[4] = {};
            if (!proc_read(pid, header, info, sizeof(info)))
                return false;

            uint32_t buckets_count = info[0];
            uint32_t first_symbol = info[1];
            uint32_t bloom_count = info[2];

            if (buckets_count == 0 || buckets_count > kMaxSymbols || bloom_count > 65536 || first_symbol > kMaxSymbols)
                return false;

            uintptr_t buckets = header + sizeof(info) + (uintptr_t)bloom_count * 8;
            std::vector<uint32_t> table(buckets_count);
            if (!proc_read(pid, buckets, table.data(), table.size() * sizeof(uint32_t)))
                return false;

            uint32_t last_bucket = 0;
            for (uint32_t value : table)
                if (value > last_bucket)
                    last_bucket = value;

            if (last_bucket < first_symbol || last_bucket >= kMaxSymbols)
                return false;

            uintptr_t chain = buckets + (uintptr_t)buckets_count * sizeof(uint32_t);
            for (uint32_t index = last_bucket; index < kMaxSymbols; index++)
            {
                uint32_t value = 0;
                if (!proc_read(pid, chain + (uintptr_t)(index - first_symbol) * 4, &value, sizeof(value)))
                    return false;
                if (value & 1)
                {
                    out = (size_t)index + 1;
                    return true;
                }
            }
            return false;
        }

        size_t symbol_count(pid_t pid, const DynamicInfo& dyn)
        {
            if (dyn.symsize && dyn.syment)
            {
                size_t count = dyn.symsize / dyn.syment;
                if (count > 0 && count <= kMaxSymbols)
                    return count;
            }
            if (dyn.hash)
            {
                uint32_t header[2] = {};
                if (proc_read(pid, dyn.hash, header, sizeof(header)) && header[1] > 0 && header[1] <= kMaxSymbols)
                    return header[1];
            }
            if (dyn.gnu_hash)
            {
                size_t count = 0;
                if (gnu_hash_symbol_count(pid, dyn.gnu_hash, count))
                    return count;
            }
            if (dyn.strtab > dyn.symtab)
            {
                size_t count = (dyn.strtab - dyn.symtab) / dyn.syment;
                if (count > 0 && count <= kMaxSymbols)
                    return count;
            }
            return 0;
        }

        struct Symbols
        {
            std::vector<Elf64_Sym> table;
            std::vector<char> strings;

            bool load(pid_t pid, const DynamicInfo& dyn)
            {
                size_t count = symbol_count(pid, dyn);
                if (count == 0)
                    return false;
                if (count > kMaxSymbols)
                    count = kMaxSymbols;

                std::vector<uint8_t> raw;
                if (!read_any(pid, dyn.symtab, count * dyn.syment, raw))
                    return false;

                count = raw.size() / dyn.syment;
                if (count == 0)
                    return false;
                table.assign(count, Elf64_Sym());
                for (size_t i = 0; i < count; i++)
                    memcpy(&table[i], raw.data() + i * dyn.syment, sizeof(Elf64_Sym));

                size_t size = dyn.strsz;
                if (size == 0 || size > kMaxTableBytes)
                    size = 1024u * 1024u;

                std::vector<uint8_t> str;
                if (!read_any(pid, dyn.strtab, size, str))
                    return false;
                strings.assign(str.begin(), str.end());
                strings.push_back(0);
                return true;
            }

            uint32_t find(const char* nid) const
            {
                for (size_t i = 1; i < table.size(); i++)
                {
                    const Elf64_Sym& sym = table[i];
                    if (sym.st_name == 0 || sym.st_name + 11 > strings.size())
                        continue;
                    if (strncmp(strings.data() + sym.st_name, nid, 11) == 0)
                        return (uint32_t)i;
                }
                return 0;
            }
        };

        bool collect_relocation_slots(pid_t pid, const ModuleInfo& module, const char* label, const char* nid, std::vector<Slot>& slots)
        {
            DynamicInfo dyn;
            slots.clear();

            if (!read_dynamic(pid, module, dyn))
                return false;

            Symbols symbols;
            if (!symbols.load(pid, dyn))
                return false;

            uint32_t wanted = symbols.find(nid);
            if (wanted == 0)
            {
                logf(padhook::kWarn, "got: %s is not in the symbol table of %s", nid, label);
                return false;
            }

            struct Table
            {
                uintptr_t address;
                size_t size;
            };
            Table tables[2] = {
                {dyn.jmprel, dyn.pltrelsz},
                {dyn.rela, dyn.relasz},
            };

            for (const Table& table : tables)
            {
                if (!slots.empty())
                    break;
                if (!table.address || table.size < sizeof(Elf64_Rela))
                    continue;

                size_t count = table.size / sizeof(Elf64_Rela);
                if (count > kMaxRelocations)
                    count = kMaxRelocations;

                std::vector<uint8_t> raw;
                if (!read_any(pid, table.address, count * sizeof(Elf64_Rela), raw))
                    continue;

                const Elf64_Rela* rela = reinterpret_cast<const Elf64_Rela*>(raw.data());
                for (size_t i = 0; i < count; i++)
                {
                    if (reloc_symbol(rela[i].r_info) != wanted)
                        continue;
                    uint32_t type = reloc_type(rela[i].r_info);
                    if (type != kRelTypeJumpSlot && type != kRelTypeGlobDat)
                        continue;

                    uintptr_t address = module.base + (uintptr_t)rela[i].r_offset;
                    bool known = false;
                    for (const Slot& slot : slots)
                        if (slot.address == address)
                            known = true;
                    if (!known && slots.size() < kMaxSlots)
                    {
                        Slot slot;
                        slot.address = address;
                        slots.push_back(slot);
                    }
                }
            }

            if (slots.empty())
            {
                logf(padhook::kWarn, "got: no relocation of %s refers to %s", label, nid);
                return false;
            }

            for (Slot& slot : slots)
            {
                uint64_t value = 0;
                if (!proc_read(pid, slot.address, &value, sizeof(value)))
                {
                    slots.clear();
                    return false;
                }
                slot.value = (uintptr_t)value;
            }

            logf(padhook::kInfo, "got: %d slot(s) for %s in %s at %#lx (first value %#lx)", (int)slots.size(), nid, label, (unsigned long)slots[0].address, (unsigned long)slots[0].value);
            return true;
        }

        bool scan_rw_slots(pid_t pid, const ModuleInfo& module, const char* label, uintptr_t needle, std::vector<Slot>& slots)
        {
            uint8_t buffer[kPageSize];
            slots.clear();

            for (const Elf64_Phdr& phdr : module.phdrs)
            {
                if (slots.size() >= kMaxSlots)
                    break;
                if (phdr.p_type != PT_LOAD || !(phdr.p_flags & PF_W))
                    continue;

                uintptr_t start = module.base + phdr.p_vaddr;
                size_t size = (size_t)phdr.p_memsz;
                if (size > kMaxScanBytes)
                    size = kMaxScanBytes;

                for (size_t offset = 0; offset + 8 <= size; offset += kPageSize)
                {
                    size_t chunk = size - offset;
                    if (chunk > sizeof(buffer))
                        chunk = sizeof(buffer);
                    if (!proc_read(pid, start + offset, buffer, chunk))
                        break;

                    for (size_t i = 0; i + 8 <= chunk; i += 8)
                    {
                        uintptr_t value = 0;
                        memcpy(&value, buffer + i, sizeof(value));
                        if (value != needle)
                            continue;
                        Slot slot;
                        slot.address = start + offset + i;
                        slot.value = value;
                        slots.push_back(slot);
                        if (slots.size() >= kMaxSlots)
                            break;
                    }
                    if (slots.size() >= kMaxSlots)
                        break;
                }
            }

            if (!slots.empty())
                logf(padhook::kInfo, "got: %d pointer slot(s) holding %#lx (%s)", (int)slots.size(), (unsigned long)needle, label);
            return !slots.empty();
        }

        bool collect_value_slots(pid_t pid, const ModuleInfo& module, uintptr_t needle, std::vector<Slot>& slots)
        {
            DynamicInfo dyn;
            slots.clear();

            if (!read_dynamic(pid, module, dyn))
                return false;
            if (!dyn.jmprel || dyn.pltrelsz < sizeof(Elf64_Rela))
                return false;

            size_t count = dyn.pltrelsz / sizeof(Elf64_Rela);
            if (count > kMaxRelocations)
                count = kMaxRelocations;

            std::vector<uint8_t> raw;
            if (!read_any(pid, dyn.jmprel, count * sizeof(Elf64_Rela), raw))
                return false;

            const Elf64_Rela* rela = reinterpret_cast<const Elf64_Rela*>(raw.data());
            for (size_t i = 0; i < count; i++)
            {
                uint32_t type = reloc_type(rela[i].r_info);
                if (type != kRelTypeJumpSlot && type != kRelTypeGlobDat)
                    continue;

                uintptr_t address = module.base + (uintptr_t)rela[i].r_offset;
                uint64_t value = 0;
                if (!proc_read(pid, address, &value, sizeof(value)))
                    continue;
                if (value != (uint64_t)needle)
                    continue;

                bool known = false;
                for (const Slot& slot : slots)
                    if (slot.address == address)
                        known = true;
                if (known)
                    continue;

                Slot slot;
                slot.address = address;
                slot.value = (uintptr_t)value;
                slots.push_back(slot);
                if (slots.size() >= kMaxSlots)
                    break;
            }

            if (!slots.empty())
                logf(padhook::kInfo, "got: %d slot(s) hold %#lx by value", (int)slots.size(), (unsigned long)needle);
            return !slots.empty();
        }

        enum PageFilter
        {
            kAnyPage = 0,
            kWritablePage = 1,
            kExecutablePage = 2,
        };

        bool page_matches_filter(pid_t pid, uintptr_t address, PageFilter filter)
        {
            bool writable = false;
            bool executable = false;

            if (filter == kAnyPage)
                return true;
            if (!page_permissions(pid, address, writable, executable))
                return true;
            return filter == kWritablePage ? writable : executable;
        }

        bool find_zero_bytes(pid_t pid, uintptr_t start, uintptr_t end, size_t need, size_t pages, PageFilter filter, uintptr_t& out)
        {
            if (end <= start || need == 0 || need > kPageSize)
                return false;

            uintptr_t page = align_down(end - 1, kPageSize);
            uintptr_t stop = align_down(start, kPageSize);
            uint8_t buffer[kPageSize];

            for (size_t scanned = 0; scanned < pages && page >= stop; scanned++, page -= kPageSize)
            {
                if (!proc_read(pid, page, buffer, sizeof(buffer)))
                    continue;

                size_t from = sizeof(buffer) - need;
                bool zero = true;
                for (size_t i = from; i < sizeof(buffer); i++)
                {
                    if (buffer[i] != 0)
                    {
                        zero = false;
                        break;
                    }
                }
                if (!zero)
                    continue;
                if (!page_matches_filter(pid, page, filter))
                    continue;

                uintptr_t candidate = page + sizeof(buffer) - need;
                if (candidate < start)
                    continue;
                candidate = align_down(candidate, 16);
                if (candidate < start)
                    continue;
                out = candidate;
                return true;
            }
            return false;
        }

        bool find_code_page(pid_t pid, const ModuleInfo& module, uintptr_t& out)
        {
            size_t need = align_up(kStubSize, 16);
            uintptr_t start = 0;
            uintptr_t end = 0;

            if (mapping_at(pid, module.base, 0x4, start, end) && find_zero_bytes(pid, start, end, need, 64, kExecutablePage, out))
                return true;

            uintptr_t limit = module.mapsize ? module.base + module.mapsize : 0;
            for (const Elf64_Phdr& phdr : module.phdrs)
            {
                if (phdr.p_type != PT_LOAD || !(phdr.p_flags & PF_X))
                    continue;

                start = module.base + phdr.p_vaddr;
                end = start + (uintptr_t)phdr.p_memsz;
                if (limit && end > limit)
                    end = limit;
                if (find_zero_bytes(pid, start, end, need, 64, kExecutablePage, out))
                    return true;

                uintptr_t window = 32u * 1024u * 1024u;
                uintptr_t from = end > window ? end - window : start;
                if (from > start && find_zero_bytes(pid, from, end, need, 8192, kExecutablePage, out))
                    return true;
            }
            return false;
        }

        bool find_context_page(pid_t pid, const ModuleInfo& module, uintptr_t& out)
        {
            size_t need = align_up(kContextSize, 16);
            uintptr_t limit = module.mapsize ? module.base + module.mapsize : 0;

            for (const Elf64_Phdr& phdr : module.phdrs)
            {
                if (phdr.p_type != PT_LOAD || !(phdr.p_flags & PF_W))
                    continue;
                uintptr_t start = module.base + phdr.p_vaddr;
                uintptr_t end = start + (uintptr_t)phdr.p_memsz;
                if (limit && end > limit)
                    end = limit;
                if (find_zero_bytes(pid, start, end, need, 512, kWritablePage, out))
                    return true;
            }
            return false;
        }

        bool find_context_page_anywhere(pid_t pid, const ModuleInfo& module, uintptr_t& out)
        {
            size_t need = align_up(kContextSize, 16);
            uintptr_t end = module.base + module.mapsize;
            uintptr_t span = 8u * 1024u * 1024u;
            uintptr_t start = end > span ? end - span : module.base;

            if (!module.mapsize || end <= module.base)
                return false;
            return find_zero_bytes(pid, start, end, need, 2048, kWritablePage, out);
        }

        uint32_t dynlib_handle_any(pid_t pid, const char* name)
        {
            uint32_t handle = 0;
            if (kernel_dynlib_handle(pid, name, &handle) == 0 && handle)
                return handle;

            std::string alternative(name);
            size_t dot = alternative.rfind('.');
            if (dot != std::string::npos)
            {
                alternative.erase(dot);
                alternative += ".sprx";
                if (kernel_dynlib_handle(pid, alternative.c_str(), &handle) == 0 && handle)
                    return handle;
            }
            return 0;
        }

        bool collect_modules(pid_t pid, ModuleInfo& eboot, std::vector<ModuleInfo>& out)
        {
            static const char* const kNames[] = {
                "libScePad.sprx", "libSceFios2.sprx", "libSceLibcInternal.sprx", "libkernel.sprx", "libSceSysmodule.sprx", "libSceUserService.sprx", "libSceSystemService.sprx",
            };

            out.clear();
            if (!find_eboot_module(pid, eboot))
                return false;
            out.push_back(eboot);

            for (const char* name : kNames)
            {
                if (out.size() >= kMaxModules)
                    break;
                ModuleInfo module;
                if (find_module(pid, name, module))
                    out.push_back(module);
            }
            return true;
        }

        bool find_scratch(pid_t pid, const std::vector<ModuleInfo>& modules, uintptr_t& code, uintptr_t& context, uintptr_t& code_page)
        {
            for (const ModuleInfo& module : modules)
                if (find_code_page(pid, module, code))
                    break;

            if (!code)
            {
                logf(padhook::kError, "scratch: no zero padding at the end of an executable segment");
                return false;
            }
            code_page = align_down(code, kPageSize);

            for (const ModuleInfo& module : modules)
                if (find_context_page(pid, module, context))
                    break;

            if (!context)
            {
                logf(padhook::kWarn, "scratch: no zero page in a writable segment of the "
                                     "kernel dynlib ranges; scanning the image tail");
                for (const ModuleInfo& module : modules)
                    if (find_context_page_anywhere(pid, module, context))
                        break;
            }
            if (!context)
            {
                logf(padhook::kError, "scratch: no zero page in a writable segment");
                return false;
            }

            logf(padhook::kInfo, "scratch: code=%#lx page=%#lx context=%#lx", (unsigned long)code, (unsigned long)code_page, (unsigned long)context);
            return true;
        }

        intptr_t resolve_by_name(pid_t pid, const char* name)
        {
            uint32_t handles[5] = {
                kLibkernelHandle, dynlib_handle_any(pid, "libkernel.prx"), dynlib_handle_any(pid, "libc.prx"), dynlib_handle_any(pid, "libSceLibcInternal.sprx"), kSystemHandle,
            };

            for (uint32_t handle : handles)
            {
                if (!handle)
                    continue;
                intptr_t address = kernel_dynlib_dlsym(pid, handle, name);
                if (address)
                    return address;
            }
            return 0;
        }

    }
}
