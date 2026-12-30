// The project target owns proof generation. Storage only checks content-bound decisions.
#include <karyo/project.hpp>
#include <karyo/smt_engine.hpp>
#include <karyo/workspace.hpp>

#include <chrono>

#include <stdexcept>

namespace karyo {

EquivResult Workspace::prove_staged(VA va, uint32_t max_loop_iters) {
  const auto parent = begin_proof(va);
  const auto baseline = load_function_ir(va, parent);
  const auto candidate = load_function_ir(va);
  if (!baseline || !candidate || *baseline == *candidate)
    throw std::runtime_error("Proof requires trusted baseline IR and a distinct staged candidate");
  return check_staged(va, max_loop_iters, parent, *baseline, *candidate, false);
}

EquivResult Project::prove_staged(VA va, uint32_t max_loop_iters) {
  if (workspace_->load_function_ir(va, "HEAD"))
    return workspace_->prove_staged(va, max_loop_iters);

  const auto parent = workspace_->begin_proof(va);
  const auto candidate = workspace_->load_function_ir(va);
  if (!candidate) throw std::runtime_error("Proof requires a staged candidate");
  const auto staged = LiftedModule::from_bitcode(*candidate, workspace_->arch(), va);
  if (!staged->verify()) throw std::runtime_error("Invalid staged IR");
  const auto reference = original_bitcode(va, *staged);
  return workspace_->check_staged(va, max_loop_iters, parent, reference, *candidate, true);
}

EquivResult Workspace::check_staged(VA va, uint32_t max_loop_iters, const std::string& parent,
                                    const std::vector<uint8_t>& reference, const std::vector<uint8_t>& candidate,
                                    bool first_edit) {
  const auto staged = LiftedModule::from_bitcode(candidate, arch(), va);
  const auto original = LiftedModule::from_bitcode(reference, arch(), va);
  if (!original->verify() || !staged->verify())
    throw std::runtime_error("Invalid IR in proof inputs");

  EquivOptions options;
  options.fuzz_rounds = 0;
  options.max_loop_iters = max_loop_iters;
  const auto started = std::chrono::steady_clock::now();
  auto result = SmtEngine::verify_equiv(*original, *staged, options);
  const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - started).count();
  auto decision = Decision::Unknown;
  if (result.status == EquivStatus::Proven && result.equivalent) decision = Decision::Proven;
  if (result.status == EquivStatus::CounterexampleFound) decision = Decision::Counterexample;
  // Empty parent hash binds a first proof to the absence of a committed version.
  const std::vector<uint8_t> absent;
  record_decision(va, parent, first_edit ? absent : reference, candidate, decision,
                  static_cast<uint64_t>(elapsed_ms),
                  make_proof_config(va, max_loop_iters));
  return result;
}

}  // namespace karyo
