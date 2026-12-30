#include "smt_internal.hpp"

#include <karyo/smt_engine.hpp>

#include <llvm/IR/Function.h>
#include <llvm/IR/Module.h>
#include <karyo/smt.hpp>

#include <algorithm>
#include <chrono>
#include <functional>
#include <string>

namespace karyo {

using namespace smt_detail;

namespace {

using QueryBuilder = std::function<bool(const SymFunctionResult&, smt::Context&, smt::Expr&, std::string&)>;

WitnessResult run_witness_query(const LiftedModule& mod, const OverlayMap* overlay, uint32_t timeout_ms,
                                uint32_t max_loop_iters, const QueryBuilder& build) {
  WitnessResult result;
  try {
    const llvm::Function* F = find_main_func(mod.module());
    if (!F) {
      result.reason = "Missing function definition in module";
      return result;
    }
    const Arch arch = mod.arch();
    const bool raw_abi = is_raw_state_func(*F, arch);
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max<uint32_t>(1u, timeout_ms));

    smt::Context ctx;
    SmtTranslator translator(ctx, arch, overlay);
    SymFunctionResult sym = translator.translate(*F, max_loop_iters, nullptr, deadline);
    if (sym.timed_out) {
      result.reason = "Bitwuzla translation timed out";
      return result;
    }
    if (!sym.sound) {
      result.reason = sym.unsound_reason.empty() ? "Symbolic translation was unsound" : sym.unsound_reason;
      return result;
    }

    smt::Expr query;
    std::string build_error;
    if (!build(sym, ctx, query, build_error)) {
      result.reason = build_error.empty() ? "No such query target in module" : build_error;
      return result;
    }

    if (!sym.truncated.is_false()) query = query && !sym.truncated;
    if (!sym.ub_triggered.is_false()) query = query && !sym.ub_triggered;
    if (!sym.indirect_jumps.empty()) {
      smt::Expr any_ind = ctx.bool_val(false);
      for (const auto& site : sym.indirect_jumps) any_ind = any_ind || site.reach;
      query = query && !any_ind;
    }
    query = query.simplify();
    if (query.is_false()) {
      result.status = "unsat";
      result.reason = "No input satisfies the query";
      return result;
    }

    const uint32_t remaining = remaining_budget_ms(deadline);
    if (remaining == 0) {
      result.reason = "Bitwuzla solver returned unknown / timed out";
      return result;
    }
    smt::Solver solver(ctx, remaining, smt::ModelMode::Enabled);
    translator.add_init_constraints(solver);
    solver.add(query);
    const smt::Result answer = solver.check();
    if (answer == smt::Result::UNSAT) {
      result.status = "unsat";
      result.reason = "Unsatisfiable under the encoded path constraints";
      return result;
    }
    if (answer != smt::Result::SAT) {
      result.reason = "Bitwuzla solver returned unknown / timed out";
      return result;
    }
    result.status = "sat";
    result.satisfiable = true;
    result.reason = "Model satisfies the encoded path constraints";
    const auto& inputs = raw_abi ? translator.input_regs() : translator.input_args();
    for (const auto& [name, sym_expr] : inputs) {
      if (const std::optional<uint64_t> value = solver.value(sym_expr).as_u64()) result.values[name] = *value;
    }
    return result;
  } catch (const smt::Exception& e) {
    result.status = "unknown";
    result.satisfiable = false;
    result.reason = std::string("Bitwuzla exception: ") + e.msg();
    return result;
  }
}

}  // namespace

WitnessResult SmtEngine::solve_branch(const LiftedModule& mod, const std::string& block_name, bool take_true,
                                      const OverlayMap* overlay, uint32_t timeout_ms, uint32_t max_loop_iters) {
  return run_witness_query(
      mod, overlay, timeout_ms, max_loop_iters,
      [&](const SymFunctionResult& sym, smt::Context&, smt::Expr& query, std::string& err) {
        const auto& table = take_true ? sym.branch_true : sym.branch_false;
        auto it = table.find(block_name);
        if (it == table.end()) {
          err = "No conditional branch in block '" + block_name + "'";
          return false;
        }
        query = it->second;
        return true;
      });
}

WitnessResult SmtEngine::solve_reach(const LiftedModule& mod, const std::string& block_name,
                                     const OverlayMap* overlay, uint32_t timeout_ms, uint32_t max_loop_iters) {
  return run_witness_query(
      mod, overlay, timeout_ms, max_loop_iters,
      [&](const SymFunctionResult& sym, smt::Context&, smt::Expr& query, std::string& err) {
        auto it = sym.block_reach.find(block_name);
        if (it == sym.block_reach.end()) {
          err = "Block '" + block_name + "' is unreachable or not present";
          return false;
        }
        query = it->second;
        return true;
      });
}

WitnessResult SmtEngine::solve_return(const LiftedModule& mod, uint64_t value, const OverlayMap* overlay,
                                      uint32_t timeout_ms, uint32_t max_loop_iters) {
  return run_witness_query(
      mod, overlay, timeout_ms, max_loop_iters,
      [&](const SymFunctionResult& sym, smt::Context& ctx, smt::Expr& query, std::string& err) {
        if (sym.ret_expr.bw() == 0) {
          err = "Function has no bitvector return value";
          return false;
        }
        query = sym.returned && (sym.ret_expr == ctx.bv_val(value, sym.ret_expr.bw()));
        return true;
      });
}

}  // namespace karyo
