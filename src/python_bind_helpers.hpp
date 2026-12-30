// Python binding conversion + SEH patch metadata helpers (kept out of python_module.cpp
// to respect its LOC ratchet).
#pragma once

#include <karyo/emulator.hpp>
#include <karyo/pe_patcher.hpp>

#include <nanobind/nanobind.h>

#include <cstdint>
#include <unordered_map>
#include <string>

namespace nb = nanobind;

namespace karyo::pybind_detail {

template <typename T>
T cast_or_type_error(nb::handle obj, const char* what) {
  try {
    return nb::cast<T>(obj);
  } catch (const nb::cast_error&) {
    throw nb::type_error(what);
  }
}

inline VA py_to_va(nb::handle obj, const char* what = "Expected integer VA") {
  if (PyBool_Check(obj.ptr())) throw nb::type_error(what);
  return cast_or_type_error<VA>(obj, what);
}

inline VA seh_va(nb::handle obj, const char* what) {
  try {
    return nb::cast<VA>(obj);
  } catch (const nb::cast_error&) {
    throw nb::type_error(what);
  }
}

inline nb::object seh_field(nb::handle obj, const char* name) {
  if (nb::hasattr(obj, name)) return obj.attr(name);
  if (nb::isinstance<nb::dict>(obj)) {
    nb::dict d = nb::cast<nb::dict>(obj);
    if (d.contains(name)) return d[name];
  }
  return nb::none();
}

inline VA seh_opt_va(nb::handle obj, const char* what) {
  nb::object o = nb::borrow<nb::object>(obj);
  return o.is_none() ? 0 : seh_va(o, what);
}

inline std::unordered_map<VA, PatchSehSpec> parse_patch_seh_specs(nb::handle seh_obj) {
  std::unordered_map<VA, PatchSehSpec> out;
  if (seh_obj.is_none()) return out;
  if (!nb::isinstance<nb::dict>(seh_obj)) {
    throw nb::type_error("seh must be a dict mapping original VA to SehSpec");
  }
  for (auto [k, v] : nb::cast<nb::dict>(seh_obj)) {
    const VA orig_va = seh_va(k, "seh key must be an integer VA");
    PatchSehSpec spec;
    spec.handler_va = seh_opt_va(seh_field(v, "handler_va"), "seh handler_va");
    if (spec.handler_va == 0) spec.handler_va = seh_opt_va(seh_field(v, "handler"), "seh handler");
    nb::object scopes_obj = seh_field(v, "scopes");
    if (!scopes_obj.is_none()) {
      for (nb::handle item : nb::iter(scopes_obj)) {
        PatchSehScope sc;
        nb::object begin_obj = seh_field(item, "begin");
        if (begin_obj.is_none()) begin_obj = seh_field(item, "begin_offset");
        nb::object end_obj = seh_field(item, "end");
        if (end_obj.is_none()) end_obj = seh_field(item, "end_offset");
        if (begin_obj.is_none() || end_obj.is_none()) {
          throw nb::value_error("seh scope requires begin and end offsets");
        }
        const int64_t begin = nb::cast<int64_t>(begin_obj);
        const int64_t end = nb::cast<int64_t>(end_obj);
        if (begin < 0 || end <= begin) throw nb::value_error("seh scope requires 0 <= begin < end");
        sc.begin_offset = static_cast<uint32_t>(begin);
        sc.end_offset = static_cast<uint32_t>(end);
        sc.jump_target_va = seh_opt_va(seh_field(item, "target_va"), "seh target_va");
        if (sc.jump_target_va == 0) sc.jump_target_va = seh_opt_va(seh_field(item, "target"), "seh target");
        sc.filter_va = seh_opt_va(seh_field(item, "filter_va"), "seh filter_va");
        if (sc.filter_va == 0) sc.filter_va = seh_opt_va(seh_field(item, "filter"), "seh filter");
        sc.finally_va = seh_opt_va(seh_field(item, "finally_va"), "seh finally_va");
        if (sc.finally_va == 0) sc.finally_va = seh_opt_va(seh_field(item, "finally"), "seh finally");
        spec.scopes.push_back(sc);
      }
    }
    out.emplace(orig_va, std::move(spec));
  }
  return out;
}

inline nb::list emulation_exceptions_to_py(const EmulationResult& r) {
  nb::list out;
  for (const auto& e : r.exceptions) {
    nb::dict d;
    d["code"] = e.code;
    d["fault_pc"] = e.fault_pc;
    d["fault_addr"] = e.fault_addr;
    d["frame_index"] = e.frame_index;
    d["frame_pc"] = e.frame_pc;
    d["frame_rsp"] = e.frame_rsp;
    d["filter_va"] = e.filter_va;
    d["filter_result"] = e.filter_result;
    d["handler_va"] = e.handler_va;
    d["action"] = e.action;
    out.append(std::move(d));
  }
  return out;
}

}  // namespace karyo::pybind_detail
