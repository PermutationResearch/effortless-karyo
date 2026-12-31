#include "win64_unwind.hpp"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>

namespace karyo::win64 {
namespace {

void require(bool ok, const char* reason) {
  if (!ok) throw std::runtime_error(std::string("Win64 unwind validation failed: ") + reason);
}

uint32_t word(const std::vector<uint8_t>& bytes, size_t off) {
  require(off <= bytes.size() && bytes.size() - off >= 4, "incomplete record");
  uint32_t v;
  std::memcpy(&v, bytes.data() + off, sizeof(v));
  return v;
}

bool nonvolatile(int reg) { return reg == 3 || reg == 5 || reg == 6 || reg == 7 || (reg >= 12 && reg <= 15); }

struct Operation {
  unsigned offset;
  enum Kind { Push, Allocate, Save, Vector, Frame } kind;
  int reg;
  uint64_t value;
  bool operator==(const Operation&) const = default;
};

// Normalize decoded operations so different legal encodings of an allocation compare by size.
std::vector<Operation> read_slots(const std::vector<uint8_t>& info) {
  std::vector<Operation> ops;
  const unsigned count = info[2];
  unsigned i = 0;
  auto next = [&]() -> uint32_t {
    require(i < count, "missing operand slot");
    const size_t pos = 4 + 2 * i++;
    return info[pos] | (uint32_t(info[pos + 1]) << 8);
  };
  while (i < count) {
    const auto slot = next();
    const unsigned end = slot & 255;
    const int reg = slot >> 12;
    require(end && end <= info[1] && (ops.empty() || end <= ops.back().offset), "invalid code offset");
    switch ((slot >> 8) & 15) {
      case 0:
        require(nonvolatile(reg), "invalid push register");
        ops.push_back({end, Operation::Push, reg, 0});
        break;
      case 1: {
        require(reg <= 1, "invalid large allocation");
        uint32_t bytes = next();
        if (reg == 1) bytes |= next() << 16;
        else bytes *= 8;
        require(bytes && !(bytes % 8), "invalid allocation size");
        ops.push_back({end, Operation::Allocate, 0, bytes});
        break;
      }
      case 2:
        ops.push_back({end, Operation::Allocate, 0, 8u * (reg + 1)});
        break;
      case 3:
        // Some producers repeat the header's scaled frame offset in OpInfo.
        // The decoded frame setup still has to match both header fields.
        require((reg == 0 || reg == (info[3] >> 4)) && nonvolatile(info[3] & 15), "invalid frame register");
        ops.push_back({end, Operation::Frame, info[3] & 15, unsigned(info[3] & 240)});
        break;
      case 4:
        require(nonvolatile(reg), "invalid saved register");
        ops.push_back({end, Operation::Save, reg, next() * 8});
        break;
      case 8:
        require(reg >= 6, "invalid saved vector");
        ops.push_back({end, Operation::Vector, reg, next() * 16});
        break;
      default:
        require(false, "unsupported unwind operation");
    }
  }
  const auto frames = std::count_if(ops.begin(), ops.end(), [](auto op) { return op.kind == Operation::Frame; });
  require(frames == (info[3] ? 1 : 0), "inconsistent frame header");
  std::reverse(ops.begin(), ops.end());
  return ops;
}

bool is_reg(const ZydisDecodedOperand& op, ZydisRegister reg) {
  return op.type == ZYDIS_OPERAND_TYPE_REGISTER && op.reg.value == reg;
}

// A `jmp` thunk (VMProtect/import/detour trampoline) overwrites the original
// prologue bytes while leaving the original `.pdata` UNWIND_INFO row behind.
// Its metadata can no longer describe the current prologue, but the record
// itself is still structurally valid. Treat it as opaque rather than rejecting
// the whole binary.
bool is_jmp_thunk(const std::vector<uint8_t>& code) {
  if (code.empty()) return false;
  ZydisDecoder decoder;
  if (ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64))) {
    ZydisDecodedInstruction ins{};
    ZydisDecodedOperand args[ZYDIS_MAX_OPERAND_COUNT]{};
    if (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, code.data(), code.size(), &ins, args))) {
      return ins.mnemonic == ZYDIS_MNEMONIC_JMP;
    }
  }
  return false;
}

std::vector<Operation> decode(const std::vector<uint8_t>& code, unsigned length, int frame,
                              VA start, VA stack_probe) {
  ZydisDecoder decoder;
  require(ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64)),
          "cannot initialize decoder");
  std::vector<Operation> ops;
  // Stack aliases hold byte offsets relative to the entry RSP. This also
  // handles saves using a copy of RSP captured before a large allocation.
  std::array<std::optional<int64_t>, 16> aliases{};
  aliases[4] = 0;
  std::array<bool, 16> saved{};
  std::array<bool, 16> saved_vectors{};
  std::optional<uint32_t> probe_size;
  bool probed = false;
  auto address = [&](const ZydisDecodedOperand& mem) -> std::optional<int64_t> {
    if (mem.type != ZYDIS_OPERAND_TYPE_MEMORY || mem.mem.index != ZYDIS_REGISTER_NONE ||
        ZydisRegisterGetClass(mem.mem.base) != ZYDIS_REGCLASS_GPR64) return {};
    auto base = aliases.at(ZydisRegisterGetId(mem.mem.base));
    if (!base) return {};
    return *base + mem.mem.disp.value;
  };
  auto& sp = *aliases[4];
  unsigned pos = 0;
  while (pos < code.size()) {
    ZydisDecodedInstruction ins{};
    ZydisDecodedOperand args[ZYDIS_MAX_OPERAND_COUNT]{};
    require(ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, code.data() + pos, code.size() - pos, &ins, args)),
            "undecodable instruction");
    const auto& dst = args[0];
    const auto& src = args[1];
    const auto m = ins.mnemonic;
    const bool push = m == ZYDIS_MNEMONIC_PUSH;
    const bool alloc = m == ZYDIS_MNEMONIC_SUB && is_reg(dst, ZYDIS_REGISTER_RSP);
    if (pos == length) {
      require(!push && !alloc, "prologue omits stack adjustment");
      if (address(dst) && src.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        const auto cls = ZydisRegisterGetClass(src.reg.value);
        const int reg = ZydisRegisterGetId(src.reg.value);
        require(!(cls == ZYDIS_REGCLASS_GPR64 && nonvolatile(reg) && !saved.at(reg)) &&
                !(cls == ZYDIS_REGCLASS_XMM && reg >= 6 && !saved_vectors.at(reg)),
                "prologue omits a register save");
      }
      break;
    }
    pos += ins.length;
    require(pos <= length, "prologue ends inside an instruction");
    if (probed) require(alloc && is_reg(src, ZYDIS_REGISTER_RAX), "missing probed allocation");
    if (push) {
      require(dst.type == ZYDIS_OPERAND_TYPE_REGISTER && dst.size == 64, "unsupported push");
      const int reg = ZydisRegisterGetId(dst.reg.value);
      sp -= 8;
      if (nonvolatile(reg)) {
        require(!saved.at(reg), "duplicate register save");
        saved.at(reg) = true;
        ops.push_back({pos, Operation::Push, reg, 0});
      } else {
        ops.push_back({pos, Operation::Allocate, 0, 8});
      }
    } else if (alloc) {
      int64_t bytes = 0;
      if (src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        require(src.imm.value.s > 0, "dynamic stack size");
        bytes = src.imm.value.s;
      } else {
        require(probed && probe_size && is_reg(src, ZYDIS_REGISTER_RAX), "unverified stack size");
        bytes = *probe_size;
        probed = false;
      }
      sp -= bytes;
      ops.push_back({pos, Operation::Allocate, 0, uint64_t(bytes)});
    } else if (m == ZYDIS_MNEMONIC_CALL && dst.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
      // Only the patcher's own stack probe has the known RAX/RSP contract.
      require(stack_probe && probe_size && *probe_size &&
              dst.imm.is_relative && start + pos + dst.imm.value.s == stack_probe, "unverified prologue call");
      probed = true;
    } else if (dst.type == ZYDIS_OPERAND_TYPE_MEMORY) {
      const auto addr = address(dst);
      require(addr && *addr >= sp, "unknown stack destination");
      const auto disp = uint64_t(*addr - sp);
      const bool vector = m == ZYDIS_MNEMONIC_MOVAPS || m == ZYDIS_MNEMONIC_MOVUPS ||
                          m == ZYDIS_MNEMONIC_MOVDQA || m == ZYDIS_MNEMONIC_MOVDQU;
      require(vector || m == ZYDIS_MNEMONIC_MOV, "unsupported stack store");
      if (src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) continue;
      require(src.type == ZYDIS_OPERAND_TYPE_REGISTER, "unsupported save");
      const int reg = ZydisRegisterGetId(src.reg.value);
      if (vector) {
        require(ZydisRegisterGetClass(src.reg.value) == ZYDIS_REGCLASS_XMM, "unsupported vector");
        if (reg >= 6) {
          require(!saved_vectors.at(reg), "duplicate vector save");
          saved_vectors.at(reg) = true;
          ops.push_back({pos, Operation::Vector, reg, disp});
        }
      } else if (nonvolatile(reg)) {
        require(src.size == 64 && !saved.at(reg), "partial or duplicate register save");
        saved.at(reg) = true;
        ops.push_back({pos, Operation::Save, reg, disp});
      }
    } else if (m != ZYDIS_MNEMONIC_NOP && m != ZYDIS_MNEMONIC_ENDBR64) {
      require((m == ZYDIS_MNEMONIC_MOV || m == ZYDIS_MNEMONIC_LEA || m == ZYDIS_MNEMONIC_XOR) &&
              dst.type == ZYDIS_OPERAND_TYPE_REGISTER &&
              (ZydisRegisterGetClass(dst.reg.value) == ZYDIS_REGCLASS_GPR64 ||
               ZydisRegisterGetClass(dst.reg.value) == ZYDIS_REGCLASS_GPR32), "unsupported prologue instruction");
      const int reg = ZydisRegisterGetId(dst.reg.value);
      require(reg != 4 && (!nonvolatile(reg) || saved.at(reg)), "unsaved register write");
      std::optional<int64_t> value;
      if (dst.size == 64 && m == ZYDIS_MNEMONIC_LEA) value = address(src);
      if (dst.size == 64 && m == ZYDIS_MNEMONIC_MOV && src.type == ZYDIS_OPERAND_TYPE_REGISTER)
        value = aliases.at(ZydisRegisterGetId(src.reg.value));
      aliases.at(reg) = value;
      if (frame && reg == frame) {
        require(value && *value >= sp, "invalid frame setup");
        ops.push_back({pos, Operation::Frame, frame, uint64_t(*value - sp)});
      }
    }
    if (!probed) {
      probe_size.reset();
      if (m == ZYDIS_MNEMONIC_MOV && is_reg(dst, ZYDIS_REGISTER_EAX) &&
          src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
        probe_size = uint32_t(src.imm.value.u);
    }
  }
  require(!probed && pos == length, "truncated prologue");
  // A save made before the frame exists is described at the point the
  // allocation becomes effective, relative to the allocated frame.
  std::vector<Operation> normalized;
  std::vector<Operation> pending;
  const auto last_stack = std::find_if(ops.rbegin(), ops.rend(), [](const auto& op) {
    return op.kind == Operation::Push || op.kind == Operation::Allocate;
  });
  int64_t depth = 0;
  for (const auto& op : ops) {
    if (op.kind == Operation::Push || op.kind == Operation::Allocate) {
      depth += op.kind == Operation::Push ? 8 : op.value;
      normalized.push_back(op);
      if (&op == &*last_stack) {
        for (const auto& save : pending)
          normalized.push_back({op.offset, save.kind, save.reg, save.value + depth});
        pending.clear();
      }
    } else if ((op.kind == Operation::Save || op.kind == Operation::Vector) && !depth && sp < 0) {
      pending.push_back(op);
    } else {
      normalized.push_back(op);
    }
  }
  require(pending.empty(), "save without frame allocation");
  return normalized;
}

}  // namespace

void check_directory(const PEImage& image) {
  const auto& raw = image.raw_bytes();
  const size_t opt = size_t(word(raw, 60)) + 24;
  if (word(raw, opt + 108) <= 3) return;
  const auto rva = word(raw, opt + 136);
  const auto size = word(raw, opt + 140);
  if (!rva && !size) return;
  const auto& rows = image.pdata_entries();
  require(rva && size && size == rows.size() * 12, "invalid exception directory size");
  const auto data = image.read(image.image_base() + rva, size);
  require(data.has_value(), "unmapped exception directory");
  VA last = 0;
  size_t off = 0;
  for (const auto& row : rows) {
    require(row.start_va >= last && row.end_va > row.start_va &&
            row.start_va == image.image_base() + word(*data, off) &&
            row.end_va == image.image_base() + word(*data, off + 4) &&
            row.unwind_va == image.image_base() + word(*data, off + 8), "invalid or overlapping runtime functions");
    last = row.end_va;
    off += 12;
  }
}

void check_unwind(const PEImage& image, const PDataEntry& row, VA stack_probe) {
  const auto header = image.read(row.unwind_va, 4);
  require(row.unwind_va > image.image_base() && row.unwind_va % 4 == 0 && header.has_value(), "invalid record address");
  const auto flags = (*header)[0] >> 3;
  require(((*header)[0] & 7) == 1 && flags <= 3, "unsupported version or flags");
  const unsigned length = (*header)[1];
  require(length < row.end_va - row.start_va, "invalid prologue length");
  const unsigned slots_end = 4 + 4 * (((*header)[2] + 1) / 2);
  const auto info = image.read(row.unwind_va, slots_end + (flags ? 4 : 0));
  require(info.has_value(), "truncated unwind record");
  if (flags) require(image.is_executable(image.image_base() + word(*info, slots_end)), "invalid handler address");
  const auto code = image.read(row.start_va, std::min<VA>(length + 15, row.end_va - row.start_va));
  require(code.has_value(), "unmapped prologue");
  const auto expected = read_slots(*info);
  if (is_jmp_thunk(*code)) return;
  require(expected == decode(*code, length, (*info)[3] & 15, row.start_va, stack_probe),
          "metadata disagrees with prologue");
}

}  // namespace karyo::win64
