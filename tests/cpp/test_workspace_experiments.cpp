#include <gtest/gtest.h>
#include <karyo/project.hpp>
#include <karyo/workspace.hpp>

#include <sqlite3.h>

#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <fstream>

TEST(WorkspaceTest, ExperimentCommitRollbackAndDiff) {
  auto tmp = std::filesystem::temp_directory_path() / "karyo_test_ws_exp";
  std::filesystem::remove_all(tmp);

  auto ws = karyo::Workspace::create(tmp.string(), "dummy.exe", karyo::Arch::X86_64, 0x140000000ULL, 0x140001000ULL,
                                     "deadbeef");
  std::string root = ws->head_commit();
  EXPECT_EQ(ws->current_branch(), "main");

  // An arbitrary first save cannot establish a trusted reference.
  constexpr karyo::VA va = 0x140001000ULL;
  const std::vector<uint8_t> bytes{1, 2, 3, 4};
  ws->begin_experiment("baseline");
  ws->save_function_ir(va, bytes, karyo::IRMetrics{4, 100, 10, 20, 10, 2, 1});

  // Read committed state on a separate connection while the experiment is still active.
  auto snapshot = [&]() {
    sqlite3* raw = nullptr;
    const auto db_path = (tmp / "state.sqlite").string();
    const int rc = sqlite3_open_v2(db_path.c_str(), &raw, SQLITE_OPEN_READONLY, nullptr);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> db(raw, sqlite3_close);
    if (rc != SQLITE_OK) throw std::runtime_error("Cannot open test database");
    sqlite3_stmt* stmt = nullptr;
    const char* sql =
        "SELECT (SELECT value FROM meta WHERE key='head_commit') || ' ' || "
        "(SELECT commit_id FROM branches WHERE name='main') || ' ' || "
        "(SELECT count(*) FROM commits) || ' ' || (SELECT count(*) FROM function_states)";
    if (sqlite3_prepare_v2(db.get(), sql, -1, &stmt, nullptr) != SQLITE_OK)
      throw std::runtime_error("Cannot query test database");
    std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> query(stmt, sqlite3_finalize);
    if (sqlite3_step(stmt) != SQLITE_ROW || sqlite3_column_type(stmt, 0) != SQLITE_TEXT)
      throw std::runtime_error("Missing workspace state");
    return std::string(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0)));
  };
  const auto before = snapshot();
  ASSERT_EQ(before, root + " " + root + " 1 0");
  std::string refusal;
  try {
    ws->commit_experiment("Baseline lift");
    FAIL() << "Unchecked bytes advanced the workspace";
  } catch (const std::runtime_error& e) {
    refusal = e.what();
  }
  const auto after = snapshot();
  ASSERT_EQ(refusal, "Promotion refused for VA 5368713216: missing trusted baseline");
  ASSERT_EQ(after, before);
  ASSERT_EQ(ws->head_commit(), root);
  ASSERT_EQ(ws->current_branch(), "exp/baseline");
  ASSERT_EQ(ws->load_function_ir(va).value(), bytes);
  EXPECT_FALSE(ws->load_function_ir(va, root).has_value());
  std::cout << "REJECTION_CPP " << before << " -> " << after << " " << refusal << std::endl;

  ws->rollback_experiment();
  ws.reset();
  auto reopened = karyo::Workspace::open(tmp.string());
  EXPECT_EQ(reopened->current_branch(), "main");
  EXPECT_EQ(reopened->head_commit(), root);
  EXPECT_FALSE(reopened->load_function_ir(va).has_value());
  EXPECT_EQ(snapshot(), before);
  reopened.reset();
  std::filesystem::remove_all(tmp);
}

TEST(WorkspaceTest, GetBlobRejectsPathTraversalAndMalformedHashes) {
  auto tmp = std::filesystem::temp_directory_path() / "karyo_test_ws_traversal";
  std::filesystem::remove_all(tmp);

  auto ws = karyo::Workspace::create(tmp.string(), "dummy.exe", karyo::Arch::X86_64, 0x140000000ULL, 0x140001000ULL,
                                     "deadbeef");
  EXPECT_THROW(ws->get_blob("../../etc/passwd"), std::runtime_error);
  EXPECT_THROW(ws->get_blob("/etc/passwd"), std::runtime_error);
  EXPECT_THROW(ws->get_blob("not_a_64_char_hex_hash"), std::runtime_error);
  EXPECT_THROW(ws->get_blob(std::string(64, 'G')), std::runtime_error);
  // Valid 64-hex hash that does not exist returns nullopt cleanly
  EXPECT_FALSE(ws->get_blob(std::string(64, 'a')).has_value());

  std::filesystem::remove_all(tmp);
}

TEST(WorkspaceTest, FromRawCodeProjectCanBeReopenedForX64AndX86) {
  // 1. x86-64 raw-code project: create, commit lifted IR, close, reopen, and verify code + IR + emulation.
  {
    auto tmp = std::filesystem::temp_directory_path() / "karyo_test_reopen_raw64";
    std::filesystem::remove_all(tmp);

    const std::vector<uint8_t> code = {0x48, 0x8D, 0x41, 0x07, 0xC3};  // lea rax, [rcx+7]; ret
    {
      auto proj =
          karyo::Project::from_raw_code(karyo::Arch::X86_64, 0x140000000ULL, 0x140001000ULL, code, tmp.string());
      proj->workspace().begin_experiment("lift");
      auto lm = proj->lift_function(0x140001000ULL);
      ASSERT_NE(lm, nullptr);
      proj->workspace().commit_experiment("Lifted raw64");
    }

    auto reopened = karyo::Project::open(tmp.string());
    ASSERT_NE(reopened, nullptr);
    EXPECT_EQ(reopened->image().arch(), karyo::Arch::X86_64);
    EXPECT_EQ(reopened->image().image_base(), 0x140000000ULL);
    EXPECT_EQ(reopened->image().entry_point(), 0x140001000ULL);
    EXPECT_EQ(reopened->image().path(), "<raw>");
    auto bytes = reopened->image().base_overlay().read(0x140001000ULL, code.size());
    ASSERT_TRUE(bytes.has_value());
    EXPECT_EQ(*bytes, code);
    EXPECT_TRUE(reopened->workspace().load_function_ir(0x140001000ULL).has_value());
    karyo::EmulationOptions eopts;
    eopts.initial_regs["rcx"] = 35;
    auto emu = reopened->emulate_function(0x140001000ULL, nullptr, eopts);
    EXPECT_TRUE(emu.halted_cleanly) << emu.error;
    EXPECT_EQ(emu.final_regs.at("rax"), 42ULL);

    std::filesystem::remove_all(tmp);
  }

  // 2. x86-32 raw-code project reopen preserves 32-bit arch and image bounds.
  {
    auto tmp = std::filesystem::temp_directory_path() / "karyo_test_reopen_raw32";
    std::filesystem::remove_all(tmp);

    const std::vector<uint8_t> code = {0x8B, 0x44, 0x24, 0x04,
                                       0x83, 0xC0, 0x05, 0xC3};  // mov eax,[esp+4]; add eax,5; ret
    {
      auto proj = karyo::Project::from_raw_code(karyo::Arch::X86, 0x00400000ULL, 0x00401000ULL, code, tmp.string());
      ASSERT_NE(proj, nullptr);
    }

    auto reopened = karyo::Project::open(tmp.string());
    ASSERT_NE(reopened, nullptr);
    EXPECT_EQ(reopened->image().arch(), karyo::Arch::X86);
    EXPECT_EQ(reopened->image().image_base(), 0x00400000ULL);
    EXPECT_EQ(reopened->image().entry_point(), 0x00401000ULL);
    karyo::EmulationOptions eopts;
    eopts.stack_args = {10};
    auto emu = reopened->emulate_function(0x00401000ULL, nullptr, eopts);
    EXPECT_TRUE(emu.halted_cleanly) << emu.error;
    EXPECT_EQ(emu.final_regs.at("eax"), 15ULL);

    std::filesystem::remove_all(tmp);
  }

  // 3. Raw-code workspace missing its raw_code_blob fails cleanly with a clear error.
  {
    auto tmp = std::filesystem::temp_directory_path() / "karyo_test_reopen_raw_missing";
    std::filesystem::remove_all(tmp);

    {
      auto ws = karyo::Workspace::create(tmp.string(), "<raw>", karyo::Arch::X86_64, 0x140000000ULL, 0x140001000ULL,
                                         "deadbeef");
      ASSERT_NE(ws, nullptr);
    }
    EXPECT_THROW(karyo::Project::open(tmp.string()), std::runtime_error);

    std::filesystem::remove_all(tmp);
  }

  // 4. Empty raw code round-trips cleanly.
  {
    auto tmp = std::filesystem::temp_directory_path() / "karyo_test_reopen_raw_empty";
    std::filesystem::remove_all(tmp);
    const std::vector<uint8_t> empty_code;
    {
      auto proj =
          karyo::Project::from_raw_code(karyo::Arch::X86_64, 0x140000000ULL, 0x140001000ULL, empty_code, tmp.string());
      ASSERT_NE(proj, nullptr);
    }
    auto reopened = karyo::Project::open(tmp.string());
    ASSERT_NE(reopened, nullptr);
    EXPECT_EQ(reopened->image().arch(), karyo::Arch::X86_64);
    EXPECT_EQ(reopened->image().path(), "<raw>");
    EXPECT_TRUE(reopened->workspace().raw_code().has_value());
    EXPECT_TRUE(reopened->workspace().raw_code()->empty());
    std::filesystem::remove_all(tmp);
  }

  // 5. Overwriting an existing raw-code workspace via Workspace::create clears stale raw_code_blob
  //    unconditionally (for both non-raw and `<raw>` re-creation), and blob integrity catches
  //    corrupt zstd, sha256 mismatch, and missing blob files.
  {
    auto tmp = std::filesystem::temp_directory_path() / "karyo_test_reopen_raw_integrity";
    std::filesystem::remove_all(tmp);
    const std::vector<uint8_t> code_a = {0x90, 0xC3};
    const std::vector<uint8_t> code_b = {0xCC, 0xC3};
    std::string hash_a;
    std::string hash_b;
    {
      auto proj =
          karyo::Project::from_raw_code(karyo::Arch::X86_64, 0x140000000ULL, 0x140001000ULL, code_a, tmp.string());
      hash_a = proj->image().sha256();
      hash_b = proj->workspace().put_blob(code_b);
    }

    // Valid-zstd content whose SHA-256 mismatches the filename hash is rejected by get_blob() and Project::open().
    const auto blob_a_path = tmp / "objects" / (hash_a + ".zst");
    const auto blob_b_path = tmp / "objects" / (hash_b + ".zst");
    const auto saved_a_path = tmp / "objects" / "saved_a.bak";
    std::filesystem::copy_file(blob_a_path, saved_a_path);
    std::filesystem::copy_file(blob_b_path, blob_a_path, std::filesystem::copy_options::overwrite_existing);
    {
      auto ws = karyo::Workspace::open(tmp.string());
      EXPECT_THROW(ws->get_blob(hash_a), std::runtime_error);
    }
    EXPECT_THROW(karyo::Project::open(tmp.string()), std::runtime_error);

    // Corrupt zstd bytes are rejected by get_blob() and Project::open().
    {
      std::ofstream ofs(blob_a_path, std::ios::binary | std::ios::trunc);
      ofs << "not-valid-zstd";
    }
    EXPECT_THROW(karyo::Project::open(tmp.string()), std::runtime_error);

    // Missing .zst file on disk is rejected by Project::open().
    std::filesystem::remove(blob_a_path);
    EXPECT_THROW(karyo::Project::open(tmp.string()), std::runtime_error);

    // Restore valid blob_a, then overwrite workspace with `<raw>` without set_raw_code -> stale blob cleared.
    std::filesystem::rename(saved_a_path, blob_a_path);
    {
      auto ws = karyo::Workspace::create(tmp.string(), "<raw>", karyo::Arch::X86, 0x00400000ULL, 0x00401000ULL, hash_b);
      EXPECT_FALSE(ws->raw_code().has_value());
    }
    EXPECT_THROW(karyo::Project::open(tmp.string()), std::runtime_error);

    // Re-populate raw_code_blob, then overwrite with a non-raw workspace -> raw_code_blob cleared.
    {
      auto ws = karyo::Workspace::open(tmp.string());
      ws->set_raw_code(code_a);
      EXPECT_TRUE(ws->raw_code().has_value());
    }
    {
      auto ws = karyo::Workspace::create(tmp.string(), "other.exe", karyo::Arch::X86_64, 0x140000000ULL, 0x140001000ULL,
                                         hash_a);
      EXPECT_FALSE(ws->raw_code().has_value());
    }
    std::filesystem::remove_all(tmp);
  }
}
