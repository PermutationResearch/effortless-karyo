// Win64 exception dispatch helpers (included by src/emulator.cpp).
#pragma once

// ---------------------------------------------------------------------------
// Win64 exception dispatch (x64 `.pdata` / `UNWIND_INFO` / C scope tables)
// ---------------------------------------------------------------------------
constexpr uint64_t kSehScratchOffset = 0x1400;

constexpr int kSehGprUcIds[16] = {
    KARYO_UC_REG_RAX, KARYO_UC_REG_RCX, KARYO_UC_REG_RDX, KARYO_UC_REG_RBX,
    KARYO_UC_REG_RSP, KARYO_UC_REG_RBP, KARYO_UC_REG_RSI, KARYO_UC_REG_RDI,
    KARYO_UC_REG_R8,  KARYO_UC_REG_R9,  KARYO_UC_REG_R10, KARYO_UC_REG_R11,
    KARYO_UC_REG_R12, KARYO_UC_REG_R13, KARYO_UC_REG_R14, KARYO_UC_REG_R15};

struct X64Ctx {
  uint64_t gpr[16] = {};  // rax rcx rdx rbx rsp rbp rsi rdi r8..r15
  uint64_t rip = 0;
  uint64_t eflags = 0;
  uint64_t xmm[16][2] = {};
};

X64Ctx capture_x64_ctx(uc_engine* uc) {
  X64Ctx c;
  for (int i = 0; i < 16; ++i) uc_reg_read(uc, kSehGprUcIds[i], &c.gpr[i]);
  uc_reg_read(uc, KARYO_UC_REG_RIP, &c.rip);
  uc_reg_read(uc, KARYO_UC_REG_EFLAGS, &c.eflags);
  for (int i = 0; i < 16; ++i) uc_reg_read(uc, KARYO_UC_REG_XMM0 + i, c.xmm[i]);
  return c;
}

bool apply_x64_ctx(uc_engine* uc, const X64Ctx& c) {
  bool ok = true;
  for (int i = 0; i < 16; ++i) {
    ok = (uc_reg_write(uc, kSehGprUcIds[i], &c.gpr[i]) == KARYO_UC_ERR_OK) && ok;
  }
  ok = (uc_reg_write(uc, KARYO_UC_REG_RIP, &c.rip) == KARYO_UC_ERR_OK) && ok;
  ok = (uc_reg_write(uc, KARYO_UC_REG_EFLAGS, &c.eflags) == KARYO_UC_ERR_OK) && ok;
  for (int i = 0; i < 16; ++i) {
    ok = (uc_reg_write(uc, KARYO_UC_REG_XMM0 + i, c.xmm[i]) == KARYO_UC_ERR_OK) && ok;
  }
  return ok;
}

template <typename T>
bool uc_read_val(uc_engine* uc, uint64_t va, T& out) {
  return uc_mem_read(uc, va, &out, sizeof(T)) == KARYO_UC_ERR_OK;
}

struct SehScopeEntry {
  uint64_t begin_va = 0;
  uint64_t end_va = 0;
  uint64_t filter_va = 0;       // 0 when catch_all
  uint64_t finally_va = 0;      // valid when is_finally
  uint64_t jump_target_va = 0;  // 0 when is_finally
  bool is_finally = false;
  bool catch_all = false;
};

struct SehUnwindInfo {
  uint8_t flags = 0;
  uint8_t prolog_size = 0;
  uint8_t count = 0;
  uint8_t frame = 0;
  std::vector<uint8_t> code_bytes;
  uint64_t handler_va = 0;
  uint64_t handler_data_va = 0;
  bool has_handler = false;
  std::vector<SehScopeEntry> scopes;
  bool has_scope_table = false;
};

bool parse_seh_unwind_info(uc_engine* uc, uint64_t image_base, uint64_t unwind_va, SehUnwindInfo& out) {
  uint8_t hdr[4];
  if (uc_mem_read(uc, unwind_va, hdr, sizeof(hdr)) != KARYO_UC_ERR_OK) return false;
  if ((hdr[0] & 7) != 1) return false;
  out.flags = hdr[0] >> 3;
  out.prolog_size = hdr[1];
  out.count = hdr[2];
  out.frame = hdr[3];
  const size_t code_bytes_n = 4 * ((static_cast<size_t>(out.count) + 1) / 2);
  out.code_bytes.assign(code_bytes_n, 0);
  if (code_bytes_n > 0 && uc_mem_read(uc, unwind_va + 4, out.code_bytes.data(), code_bytes_n) != KARYO_UC_ERR_OK) {
    return false;
  }
  const size_t handler_off = 4 + code_bytes_n;
  if (out.flags & 3) {
    uint32_t rva = 0;
    if (!uc_read_val(uc, unwind_va + handler_off, rva)) return false;
    out.has_handler = true;
    out.handler_va = image_base + rva;
    out.handler_data_va = unwind_va + handler_off + 4;
  }
  return true;
}

bool parse_seh_c_scope_table(uc_engine* uc, uint64_t image_base, uint64_t data_va, uint64_t func_va,
                             uint64_t func_end, std::vector<SehScopeEntry>& out) {
  uint32_t count = 0;
  if (!uc_read_val(uc, data_va, count)) return false;
  if (count == 0 || count > 4096) return false;
  std::vector<uint8_t> raw(static_cast<size_t>(count) * 16);
  if (uc_mem_read(uc, data_va + 4, raw.data(), raw.size()) != KARYO_UC_ERR_OK) return false;
  out.clear();
  out.reserve(count);
  for (uint32_t i = 0; i < count; ++i) {
    auto u32 = [&](size_t off) {
      uint32_t v = 0;
      std::memcpy(&v, raw.data() + static_cast<size_t>(i) * 16 + off, 4);
      return v;
    };
    const uint32_t b = u32(0), e = u32(4), h = u32(8), j = u32(12);
    const uint64_t begin_va = image_base + b;
    const uint64_t end_va = image_base + e;
    if (begin_va >= end_va) return false;
    if (begin_va < func_va || end_va > func_end) return false;
    SehScopeEntry s;
    s.begin_va = begin_va;
    s.end_va = end_va;
    if (j == 0) {
      s.is_finally = true;
      s.finally_va = image_base + h;
      s.filter_va = s.finally_va;
    } else {
      s.is_finally = false;
      s.jump_target_va = image_base + j;
      if (h == 1) {
        s.catch_all = true;
      } else {
        s.filter_va = image_base + h;
      }
    }
    out.push_back(s);
  }
  return true;
}

bool apply_seh_unwind_codes(uc_engine* uc, const SehUnwindInfo& ui, X64Ctx& ctx) {
  const auto& cb = ui.code_bytes;
  auto slot = [&](size_t idx) -> uint16_t {
    const size_t off = idx * 2;
    if (off + 1 >= cb.size()) return 0;
    return static_cast<uint16_t>(cb[off] | (static_cast<uint16_t>(cb[off + 1]) << 8));
  };
  auto read_u64_at = [&](uint64_t va, uint64_t& v) { return uc_read_val(uc, va, v); };
  size_t i = 0;
  while (i < ui.count) {
    const uint16_t s0 = slot(i);
    const uint8_t op = static_cast<uint8_t>((s0 >> 8) & 0xF);
    const uint8_t info = static_cast<uint8_t>(s0 >> 12);
    const uint16_t s1 = slot(i + 1);
    const uint16_t s2 = slot(i + 2);
    switch (op) {
      case 0: {  // UWOP_PUSH_NONVOL
        uint64_t val = 0;
        if (!read_u64_at(ctx.gpr[4], val)) return false;
        ctx.gpr[info & 15] = val;
        ctx.gpr[4] += 8;
        i += 1;
        break;
      }
      case 1: {  // UWOP_ALLOC_LARGE
        if (info == 0) {
          ctx.gpr[4] += static_cast<uint64_t>(s1) * 8;
          i += 2;
        } else {
          ctx.gpr[4] += static_cast<uint64_t>(s1) | (static_cast<uint64_t>(s2) << 16);
          i += 3;
        }
        break;
      }
      case 2:  // UWOP_ALLOC_SMALL
        ctx.gpr[4] += static_cast<uint64_t>(info) * 8 + 8;
        i += 1;
        break;
      case 3: {  // UWOP_SET_FPREG
        const int frame_reg = ui.frame & 0xF;
        const uint64_t frame_off = static_cast<uint64_t>(ui.frame >> 4) * 16;
        ctx.gpr[4] = ctx.gpr[frame_reg & 15] - frame_off;
        i += 1;
        break;
      }
      case 4: {  // UWOP_SAVE_NONVOL
        uint64_t val = 0;
        if (!read_u64_at(ctx.gpr[4] + static_cast<uint64_t>(s1) * 8, val)) return false;
        ctx.gpr[info & 15] = val;
        i += 2;
        break;
      }
      case 5: {  // UWOP_SAVE_NONVOL_FAR
        uint64_t val = 0;
        const uint64_t off = static_cast<uint64_t>(s1) | (static_cast<uint64_t>(s2) << 16);
        if (!read_u64_at(ctx.gpr[4] + off, val)) return false;
        ctx.gpr[info & 15] = val;
        i += 3;
        break;
      }
      case 8: {  // UWOP_SAVE_XMM128
        const uint64_t off = static_cast<uint64_t>(s1) * 16;
        if (uc_mem_read(uc, ctx.gpr[4] + off, ctx.xmm[info & 15], 16) != KARYO_UC_ERR_OK) return false;
        i += 2;
        break;
      }
      case 9: {  // UWOP_SAVE_XMM128_FAR
        const uint64_t off = static_cast<uint64_t>(s1) | (static_cast<uint64_t>(s2) << 16);
        if (uc_mem_read(uc, ctx.gpr[4] + off, ctx.xmm[info & 15], 16) != KARYO_UC_ERR_OK) return false;
        i += 3;
        break;
      }
      case 10:  // UWOP_PUSH_MACHFRAME
        ctx.gpr[4] += info ? 0x30 : 0x28;
        i += 1;
        break;
      default:
        i += 1;
        break;
    }
  }
  return true;
}

struct SehFrameMeta {
  bool has_row = false;
  PDataEntry row{};
  SehUnwindInfo unwind;
  bool has_scopes = false;
};

const PDataEntry* find_seh_pdata(const PEImage& image, uint64_t pc) {
  for (const auto& e : image.pdata_entries()) {
    if (e.start_va <= pc && pc < e.end_va) return &e;
  }
  if (pc > 0) {
    for (const auto& e : image.pdata_entries()) {
      if (e.start_va <= pc - 1 && pc - 1 < e.end_va) return &e;
    }
  }
  return nullptr;
}

void analyze_seh_frame(uc_engine* uc, const PEImage& image, uint64_t lookup_pc, SehFrameMeta& out) {
  const PDataEntry* row = find_seh_pdata(image, lookup_pc);
  if (!row) return;
  out.has_row = true;
  out.row = *row;
  if (!parse_seh_unwind_info(uc, image.image_base(), row->unwind_va, out.unwind)) return;
  if (out.unwind.has_handler && out.unwind.handler_data_va != 0) {
    out.has_scopes =
        parse_seh_c_scope_table(uc, image.image_base(), out.unwind.handler_data_va, row->start_va, row->end_va,
                                out.unwind.scopes);
  }
}

struct SehFrame {
  X64Ctx ctx;
  uint64_t lookup_pc = 0;
  SehFrameMeta meta;
};

bool unwind_seh_frame(uc_engine* uc, const SehFrame& frame, X64Ctx& caller_out) {
  X64Ctx c = frame.ctx;
  if (frame.meta.has_row) {
    if (!apply_seh_unwind_codes(uc, frame.meta.unwind, c)) return false;
  }
  uint64_t ret = 0;
  if (!uc_read_val(uc, c.gpr[4], ret)) return false;
  c.gpr[4] += 8;
  c.rip = ret;
  caller_out = c;
  return true;
}

bool seh_scope_covers(const SehScopeEntry& s, uint64_t pc, bool allow_prev) {
  if (pc >= s.begin_va && pc < s.end_va) return true;
  if (allow_prev && pc > 0 && pc - 1 >= s.begin_va && pc - 1 < s.end_va) return true;
  return false;
}

struct ClassifiedException {
  uint64_t code = 0;
  uint64_t fault_pc = 0;
  uint64_t fault_addr = 0;
  uint32_t param_count = 0;
  uint64_t params[15] = {};
};

bool classify_x64_exception(uc_engine* uc, int uc_err_code, const X64Ctx& ctx, ClassifiedException& out) {
  out = {};
  const bool is_av = uc_err_code == KARYO_UC_ERR_READ_UNMAPPED || uc_err_code == KARYO_UC_ERR_WRITE_UNMAPPED ||
                     uc_err_code == KARYO_UC_ERR_FETCH_UNMAPPED || uc_err_code == KARYO_UC_ERR_READ_PROT ||
                     uc_err_code == KARYO_UC_ERR_WRITE_PROT || uc_err_code == KARYO_UC_ERR_FETCH_PROT;
  if (is_av) {
    out.code = 0xC0000005ULL;  // STATUS_ACCESS_VIOLATION
    out.fault_pc = ctx.rip;
    out.param_count = 2;
    const bool is_write =
        uc_err_code == KARYO_UC_ERR_WRITE_UNMAPPED || uc_err_code == KARYO_UC_ERR_WRITE_PROT;
    out.params[0] = is_write ? 1 : 0;
    out.params[1] = out.fault_addr;
    return true;
  }
  if (uc_err_code == KARYO_UC_ERR_INSN_INVALID) {
    out.code = 0xC000001DULL;  // STATUS_ILLEGAL_INSTRUCTION
    out.fault_pc = ctx.rip;
    return true;
  }
  if (uc_err_code == KARYO_UC_ERR_EXCEPTION) {
    uint8_t prev = 0;
    if (ctx.rip > 0 && uc_mem_read(uc, ctx.rip - 1, &prev, 1) == KARYO_UC_ERR_OK && prev == 0xCC) {
      out.code = 0x80000003ULL;  // STATUS_BREAKPOINT
      out.fault_pc = ctx.rip - 1;
      return true;
    }
    uint8_t ibuf[16] = {};
    if (uc_mem_read(uc, ctx.rip, ibuf, sizeof(ibuf)) == KARYO_UC_ERR_OK) {
      ZydisDecoder dec;
      ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
      ZydisDecodedInstruction ins{};
      if (ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&dec, nullptr, ibuf, sizeof(ibuf), &ins))) {
        if (ins.mnemonic == ZYDIS_MNEMONIC_DIV || ins.mnemonic == ZYDIS_MNEMONIC_IDIV) {
          out.code = 0xC0000094ULL;  // STATUS_INTEGER_DIVIDE_BY_ZERO
          out.fault_pc = ctx.rip;
          return true;
        }
        if (ins.mnemonic == ZYDIS_MNEMONIC_INT3) {
          out.code = 0x80000003ULL;
          out.fault_pc = ctx.rip;
          return true;
        }
      }
    }
    out.code = 0xC000001DULL;
    out.fault_pc = ctx.rip;
    return true;
  }
  return false;
}

struct SehCallResult {
  bool ok = false;
  uint64_t rax = 0;
  std::string error;
};

SehCallResult call_seh_funclet(uc_engine* uc, TraceHookCtx& hook_ctx, size_t max_insns, const X64Ctx& parent,
                               uint64_t entry_va, uint64_t rcx, uint64_t rdx, uint64_t ret_sentinel) {
  SehCallResult out;
  X64Ctx child = parent;
  const uint64_t caller_rsp = parent.gpr[4] - 0x20;  // 32-byte shadow space, preserves 16-byte alignment
  const uint64_t entry_rsp = caller_rsp - 8;
  const uint64_t sentinel_val = ret_sentinel;
  if (uc_mem_write(uc, entry_rsp, &sentinel_val, sizeof(sentinel_val)) != KARYO_UC_ERR_OK) {
    out.error = "SEH dispatch could not write return sentinel";
    return out;
  }
  child.gpr[4] = entry_rsp;
  child.gpr[1] = rcx;
  child.gpr[2] = rdx;
  child.rip = entry_va;
  if (!apply_x64_ctx(uc, child)) {
    out.error = "SEH dispatch failed to apply funclet context";
    return out;
  }
  if (hook_ctx.count >= max_insns) {
    out.error = "max_insns exceeded before SEH funclet";
    return out;
  }
  const bool saved_clean = hook_ctx.stopped_cleanly;
  const bool saved_noreturn = hook_ctx.stopped_at_noreturn;
  hook_ctx.stopped_cleanly = false;
  hook_ctx.stopped_at_noreturn = false;
  const uc_err e = uc_emu_start(uc, entry_va, ret_sentinel, 0, max_insns - hook_ctx.count);
  hook_ctx.stopped_cleanly = saved_clean;
  hook_ctx.stopped_at_noreturn = saved_noreturn;
  uint64_t rip = 0, rax = 0;
  uc_reg_read(uc, KARYO_UC_REG_RIP, &rip);
  uc_reg_read(uc, KARYO_UC_REG_RAX, &rax);
  out.rax = rax;
  if (e == KARYO_UC_ERR_OK && rip == ret_sentinel) {
    out.ok = true;
    return out;
  }
  if (e == KARYO_UC_ERR_OK) {
    out.error = "SEH funclet did not return to sentinel";
  } else {
    out.error = std::string("SEH funclet faulted: ") + uc_strerror(e);
  }
  return out;
}

void write_seh_exception_state(uc_engine* uc, uint64_t scratch_va, const ClassifiedException& ce,
                               const X64Ctx& fault_ctx) {
  const uint64_t record_va = scratch_va + 0x20;
  const uint64_t context_va = scratch_va + 0x100;
  std::vector<uint8_t> rec(0x98, 0);
  auto w32 = [&](std::vector<uint8_t>& buf, size_t off, uint32_t v) { std::memcpy(buf.data() + off, &v, 4); };
  auto w64 = [&](std::vector<uint8_t>& buf, size_t off, uint64_t v) { std::memcpy(buf.data() + off, &v, 8); };
  w32(rec, 0, static_cast<uint32_t>(ce.code));
  w64(rec, 0x10, ce.fault_pc);
  w32(rec, 0x18, ce.param_count);
  const uint32_t np = std::min<uint32_t>(ce.param_count, 15);
  for (uint32_t i = 0; i < np; ++i) w64(rec, 0x20 + i * 8, ce.params[i]);
  uc_mem_write(uc, record_va, rec.data(), rec.size());

  std::vector<uint8_t> ctxbuf(0x4D0, 0);
  w32(ctxbuf, 0x30, 0x0010000B);  // CONTEXT_ALL
  w32(ctxbuf, 0x34, 0x1F80);      // MxCsr
  uint16_t cs = 0x33, ss = 0x2B;
  std::memcpy(ctxbuf.data() + 0x38, &cs, 2);
  std::memcpy(ctxbuf.data() + 0x42, &ss, 2);
  w32(ctxbuf, 0x44, static_cast<uint32_t>(fault_ctx.eflags));
  for (int i = 0; i < 16; ++i) w64(ctxbuf, 0x78 + static_cast<size_t>(i) * 8, fault_ctx.gpr[i]);
  w64(ctxbuf, 0xF8, ce.fault_pc);
  uc_mem_write(uc, context_va, ctxbuf.data(), ctxbuf.size());

  uint8_t ptrs[16] = {};
  std::memcpy(ptrs, &record_va, 8);
  std::memcpy(ptrs + 8, &context_va, 8);
  uc_mem_write(uc, scratch_va, ptrs, sizeof(ptrs));
}

struct SehDispatchResult {
  enum class Outcome { Handled, Resumed, Unhandled, Error };
  Outcome outcome = Outcome::Unhandled;
  X64Ctx resume_ctx;
  ExceptionDispatchRecord record;
  std::string error;
};

SehDispatchResult dispatch_x64_exception(uc_engine* uc, const PEImage& image, const EmulationOptions& opts,
                                         TraceHookCtx& hook_ctx, const ClassifiedException& ce,
                                         const X64Ctx& fault_ctx, uint64_t ret_sentinel) {
  SehDispatchResult res;
  res.record.code = ce.code;
  res.record.fault_pc = ce.fault_pc;
  res.record.fault_addr = ce.fault_addr;
  const bool scratch_ok = opts.map_teb_peb;
  const uint64_t scratch_va = kTebBase64 + kSehScratchOffset;
  if (scratch_ok) write_seh_exception_state(uc, scratch_va, ce, fault_ctx);

  std::vector<SehFrame> frames;
  X64Ctx cur = fault_ctx;
  uint64_t lookup_pc = ce.fault_pc;
  for (int depth = 0; depth < 256; ++depth) {
    SehFrame f;
    f.ctx = cur;
    f.lookup_pc = lookup_pc;
    analyze_seh_frame(uc, image, lookup_pc, f.meta);
    frames.push_back(f);
    X64Ctx caller;
    if (!unwind_seh_frame(uc, frames.back(), caller)) break;
    cur = caller;
    lookup_pc = cur.rip;
    if (lookup_pc == ret_sentinel || lookup_pc == 0) break;
  }

  size_t target_frame = SIZE_MAX;
  const SehScopeEntry* target_scope = nullptr;
  int64_t target_filter_result = 1;
  uint64_t target_filter_va = 0;

  for (size_t fi = 0; fi < frames.size(); ++fi) {
    const auto& fs = frames[fi];
    if (!fs.meta.has_row || !fs.meta.unwind.has_handler || !fs.meta.has_scopes) continue;
    std::vector<const SehScopeEntry*> candidates;
    for (const auto& sc : fs.meta.unwind.scopes) {
      if (sc.is_finally) continue;
      if (seh_scope_covers(sc, fs.lookup_pc, fi > 0)) candidates.push_back(&sc);
    }
    std::sort(candidates.begin(), candidates.end(), [](const SehScopeEntry* a, const SehScopeEntry* b) {
      const uint64_t wa = a->end_va - a->begin_va;
      const uint64_t wb = b->end_va - b->begin_va;
      if (wa != wb) return wa < wb;
      return a->begin_va > b->begin_va;
    });
    for (const SehScopeEntry* sc : candidates) {
      bool accept = false;
      int64_t filter_result = 1;
      if (!sc->catch_all) {
        const uint64_t rcx = scratch_ok ? scratch_va : 0;
        const uint64_t rdx = fs.ctx.gpr[4];
        auto call =
            call_seh_funclet(uc, hook_ctx, opts.max_insns, fs.ctx, sc->filter_va, rcx, rdx, ret_sentinel);
        if (!call.ok) {
          res.outcome = SehDispatchResult::Outcome::Error;
          res.error = call.error;
          res.record.action = "error";
          return res;
        }
        filter_result = static_cast<int64_t>(static_cast<int32_t>(call.rax));
        if (filter_result == 1) {
          accept = true;
        } else if (filter_result == -1) {
          res.outcome = SehDispatchResult::Outcome::Resumed;
          res.resume_ctx = fault_ctx;
          res.record.action = "resumed";
          res.record.frame_index = static_cast<uint32_t>(fi);
          res.record.frame_pc = fs.lookup_pc;
          res.record.frame_rsp = fs.ctx.gpr[4];
          res.record.filter_va = sc->filter_va;
          res.record.filter_result = filter_result;
          return res;
        }
      } else {
        accept = true;
      }
      if (accept) {
        target_frame = fi;
        target_scope = sc;
        target_filter_result = filter_result;
        target_filter_va = sc->catch_all ? 0 : sc->filter_va;
        break;
      }
    }
    if (target_frame != SIZE_MAX) break;
  }

  auto run_finally = [&](size_t fi, const SehScopeEntry& sc) -> bool {
    const auto& fs = frames[fi];
    const uint64_t rcx = scratch_ok ? scratch_va : 0;
    const uint64_t rdx = fs.ctx.gpr[4];
    auto call = call_seh_funclet(uc, hook_ctx, opts.max_insns, fs.ctx, sc.finally_va, rcx, rdx, ret_sentinel);
    if (!call.ok) {
      res.outcome = SehDispatchResult::Outcome::Error;
      res.error = call.error;
      res.record.action = "error";
      return false;
    }
    return true;
  };

  auto collect_finallys = [&](size_t fi, const SehScopeEntry* except_scope) {
    std::vector<const SehScopeEntry*> fins;
    const auto& fs = frames[fi];
    if (!fs.meta.has_scopes) return fins;
    for (const auto& sc : fs.meta.unwind.scopes) {
      if (!sc.is_finally || !seh_scope_covers(sc, fs.lookup_pc, fi > 0)) continue;
      if (except_scope != nullptr) {
        const bool nested = sc.begin_va >= except_scope->begin_va && sc.end_va <= except_scope->end_va;
        const bool same = sc.begin_va == except_scope->begin_va && sc.end_va == except_scope->end_va;
        if (!nested || same) continue;
      }
      fins.push_back(&sc);
    }
    std::sort(fins.begin(), fins.end(), [](const SehScopeEntry* a, const SehScopeEntry* b) {
      return (a->end_va - a->begin_va) < (b->end_va - b->begin_va);
    });
    return fins;
  };

  if (target_frame == SIZE_MAX) {
    for (size_t fi = 0; fi < frames.size(); ++fi) {
      for (const SehScopeEntry* fin : collect_finallys(fi, nullptr)) {
        if (!run_finally(fi, *fin)) return res;
      }
    }
    res.outcome = SehDispatchResult::Outcome::Unhandled;
    res.record.action = "unhandled";
    res.record.frame_pc = frames.empty() ? ce.fault_pc : frames[0].lookup_pc;
    res.record.frame_rsp = frames.empty() ? fault_ctx.gpr[4] : frames[0].ctx.gpr[4];
    return res;
  }

  for (size_t fi = 0; fi <= target_frame; ++fi) {
    const SehScopeEntry* except_scope = (fi == target_frame) ? target_scope : nullptr;
    for (const SehScopeEntry* fin : collect_finallys(fi, except_scope)) {
      if (!run_finally(fi, *fin)) return res;
    }
  }

  X64Ctx target = frames[target_frame].ctx;
  target.rip = target_scope->jump_target_va;
  target.gpr[2] = frames[target_frame].ctx.gpr[4];  // RDX = establisher frame for handler funclet
  if (scratch_ok) target.gpr[1] = scratch_va;        // RCX = EXCEPTION_POINTERS* (best-effort)
  res.outcome = SehDispatchResult::Outcome::Handled;
  res.resume_ctx = target;
  res.record.action = "handled";
  res.record.frame_index = static_cast<uint32_t>(target_frame);
  res.record.frame_pc = frames[target_frame].lookup_pc;
  res.record.frame_rsp = frames[target_frame].ctx.gpr[4];
  res.record.filter_va = target_filter_va;
  res.record.filter_result = target_filter_result;
  res.record.handler_va = target_scope->jump_target_va;
  return res;
}
