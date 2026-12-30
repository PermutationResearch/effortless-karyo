"""Win64 exception metadata readers (UNWIND_INFO, C scope tables, C++ FuncInfo, LSDA call sites).

These are read-only structural readers over a PE ``Project``.  They answer the questions
involved in exception dispatch without running a handler: which __try/__finally/__except
scope covers an address, which C++ destructors/try blocks are active, and whether a call
site has a landing pad.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

MAX_ENTRIES = 0x10000
MAX_SCOPES = 0x1000


@dataclass(frozen=True)
class SehScope:
    """One C scope-table entry for a rebuilt function's Win64 exception metadata.

    ``begin``/``end`` are byte offsets relative to the rebuilt function entry.  An
    ``__except`` scope sets ``target_va`` (and optionally ``filter_va``; ``None`` is
    catch-all).  A ``__finally`` scope sets ``finally_va`` and leaves ``target_va`` unset.
    """

    begin: int
    end: int
    target_va: Optional[int] = None
    filter_va: Optional[int] = None
    finally_va: Optional[int] = None

    def __post_init__(self) -> None:
        if self.begin < 0 or self.end <= self.begin:
            raise ValueError("SehScope requires 0 <= begin < end")
        if (self.target_va is None) == (self.finally_va is None):
            raise ValueError("SehScope needs exactly one of target_va (__except) or finally_va (__finally)")

    @classmethod
    def except_(cls, begin: int, end: int, target_va: int, filter_va: Optional[int] = None) -> "SehScope":
        return cls(begin=begin, end=end, target_va=target_va, filter_va=filter_va)

    @classmethod
    def finally_(cls, begin: int, end: int, finally_va: int) -> "SehScope":
        return cls(begin=begin, end=end, finally_va=finally_va)


@dataclass(frozen=True)
class SehSpec:
    """Win64 C scope-table metadata attached to one patched function.

    ``handler_va`` is the language handler address (normally ``__C_specific_handler``).
    """

    handler_va: int
    scopes: Tuple[SehScope, ...] = ()


class _Reader:
    def __init__(self, project: Any, overlay: Any = None):
        self.p = project
        self.base = int(project.image_base)
        self.overlay = overlay

    def read(self, va: int, size: int) -> bytes:
        if size <= 0:
            return b""
        return self.p.read_bytes(va, size, overlay=self.overlay)

    def u8(self, va: int) -> int:
        return self.read(va, 1)[0]

    def u16(self, va: int) -> int:
        return int.from_bytes(self.read(va, 2), "little")

    def u32(self, va: int) -> int:
        return int.from_bytes(self.read(va, 4), "little")

    def i32(self, va: int) -> int:
        return int.from_bytes(self.read(va, 4), "little", signed=True)

    def u64(self, va: int) -> int:
        return int.from_bytes(self.read(va, 8), "little")

    def mapped(self, va: int, size: int = 1) -> bool:
        try:
            self.read(va, size)
            return True
        except Exception:
            return False


@dataclass(frozen=True)
class UnwindCode:
    offset: int
    operation: int
    info: int
    extra: int = 0


@dataclass(frozen=True)
class UnwindInfo:
    va: int
    version: int
    flags: int
    prolog_size: int
    frame_register: int
    frame_offset: int
    codes: Tuple[UnwindCode, ...]
    handler_va: Optional[int] = None
    handler_data_va: Optional[int] = None

    @property
    def has_handler(self) -> bool:
        return bool(self.flags & 0x3)

    @property
    def is_chained(self) -> bool:
        return bool(self.flags & 0x4)

    @property
    def is_ehandler(self) -> bool:
        return bool(self.flags & 0x1)

    @property
    def is_uhandler(self) -> bool:
        return bool(self.flags & 0x2)


@dataclass(frozen=True)
class CScope:
    begin_va: int
    end_va: int
    handler_va: Optional[int]  # filter VA, None for catch-all; finally VA when kind == "finally"
    jump_target_va: Optional[int]  # handler target; None for __finally
    kind: str = "except"  # "except" | "finally"

    @property
    def catches_all(self) -> bool:
        return self.kind == "except" and self.handler_va is None

    def contains(self, pc: int) -> bool:
        return self.begin_va <= pc < self.end_va


@dataclass
class CScopeTable:
    data_va: int
    scopes: List[CScope] = field(default_factory=list)

    def catches(self) -> bool:
        return any(s.kind == "except" for s in self.scopes)

    def finally_blocks(self) -> List[int]:
        out: List[int] = []
        for s in self.scopes:
            if s.kind == "finally" and s.handler_va is not None and s.handler_va not in out:
                out.append(s.handler_va)
        return out

    def scopes_at(self, pc: int) -> List[CScope]:
        return [s for s in self.scopes if s.contains(pc)]

    def steps_at(self, pc: int) -> List["UnwindStep"]:
        out: List[UnwindStep] = []
        for s in self.scopes:
            if not s.contains(pc):
                continue
            if s.kind == "finally":
                out.append(UnwindStep("finally", s.handler_va or 0, depth=0))
            else:
                out.append(
                    UnwindStep(
                        "except",
                        s.jump_target_va or 0,
                        handler_va=s.jump_target_va or 0,
                        filter_va=s.handler_va,
                        catches_all=s.catches_all,
                        depth=0,
                    )
                )
                if s.catches_all:
                    return out
        return out


@dataclass(frozen=True)
class UnwindStep:
    kind: str  # "destructor" | "finally" | "except" | "catch"
    code_va: int = 0
    handler_va: int = 0
    filter_va: Optional[int] = None
    catches_all: bool = False
    depth: int = 0
    given: str = ""  # destructor argument mode
    offset: int = 0


@dataclass
class CallSiteTable:
    sound: bool
    sites: List[Tuple[int, int, int]] = field(default_factory=list)  # begin, size, landing

    def after(self, distance: int) -> str:
        """'passes' | 'lands' | 'ends' for a return address at `distance` from function start."""
        for begin, size, landing in self.sites:
            if begin < distance <= begin + size:
                return "passes" if landing == 0 else "lands"
        return "ends"


@dataclass
class CxxCatch:
    code_va: int
    type_va: int = 0
    how: int = 0
    object: int = 0
    places: Tuple[int, int] = (0, 0)
    in_function: bool = False
    gives_object: bool = False
    filter_va: int = 0

    @property
    def condition_va(self) -> int:
        if not self.in_function:
            return 0
        return self.filter_va or self.type_va

    @property
    def takes_all(self) -> bool:
        return self.in_function and self.condition_va == 0


@dataclass
class CxxTry:
    low: int
    high: int
    last: int
    catches: List[CxxCatch] = field(default_factory=list)


@dataclass
class CxxState:
    next: int
    destructor_va: int = 0
    given: str = ""
    offset: int = 0


@dataclass
class CxxPlace:
    begin_va: int
    state: int


@dataclass
class CxxFunctionInfo:
    table_va: int
    function_va: int
    version: int
    states: List[CxxState] = field(default_factory=list)
    tries: List[CxxTry] = field(default_factory=list)
    places: List[CxxPlace] = field(default_factory=list)
    noexcept_: bool = False
    asynchronous: bool = False
    supported: bool = True
    describes_handler: bool = False

    def catches(self) -> bool:
        return bool(self.tries)

    def destructors(self) -> List[int]:
        return [s.destructor_va for s in self.states if s.destructor_va]

    def handlers(self) -> List[int]:
        return [c.code_va for t in self.tries for c in t.catches]

    def state_at(self, pc: int) -> int:
        lo, hi = 0, len(self.places)
        while lo < hi:
            mid = (lo + hi) // 2
            if self.places[mid].begin_va <= pc:
                lo = mid + 1
            else:
                hi = mid
        return self.places[lo - 1].state if lo else -1

    def depth_of(self, state: int) -> int:
        return sum(1 for t in self.tries if t.high < state <= t.last)

    def depth_at(self, pc: int) -> int:
        return self.depth_of(self.state_at(pc))

    def steps_from(self, state: int) -> List[UnwindStep]:
        out: List[UnwindStep] = []
        seen = 0
        while state != -1 and 0 <= state < len(self.states) and seen <= len(self.states):
            seen += 1
            st = self.states[state]
            depth = self.depth_of(state)
            if st.destructor_va:
                out.append(UnwindStep("destructor", st.destructor_va, depth=depth, given=st.given, offset=st.offset))
            for idx, tr in enumerate(self.tries):
                if tr.low == state:
                    for c in tr.catches:
                        out.append(UnwindStep("catch", c.code_va, handler_va=c.code_va, depth=depth))
            state = st.next
        return out

    def steps_after(self, pc: int) -> List[UnwindStep]:
        return self.steps_from(self.state_at(pc))

    def steps_out_of(self, index: int) -> List[UnwindStep]:
        if index < 0 or index >= len(self.tries):
            return []
        low = self.tries[index].low
        if low < 0 or low >= len(self.states):
            return []
        return self.steps_from(self.states[low].next)


def read_unwind_info(project: Any, unwind_va: int, *, overlay: Any = None) -> Optional[UnwindInfo]:
    r = _Reader(project, overlay)
    try:
        b0, prolog, count, frame = r.read(unwind_va, 4)
    except Exception:
        return None
    version = b0 & 7
    flags = b0 >> 3
    if version != 1 or flags > 7:
        return None
    frame_reg = frame & 0xF
    frame_off = (frame >> 4) * 16
    codes_end = 4 + 4 * ((count + 1) // 2)
    try:
        raw = r.read(unwind_va, codes_end)
    except Exception:
        return None
    codes: List[UnwindCode] = []
    i = 0
    try:
        while i < count:
            pos = unwind_va + 4 + 2 * i
            end = r.u8(pos)
            what = r.u8(pos + 1)
            op = what & 0xF
            info = what >> 4
            extra = 0
            slots = _unwind_slots(op, info)
            if slots == 0 or i + slots > count:
                return None
            if slots >= 2:
                extra = r.u16(unwind_va + 4 + 2 * (i + 1))
                if slots >= 3:
                    extra |= r.u16(unwind_va + 4 + 2 * (i + 2)) << 16
            codes.append(UnwindCode(end, op, info, extra))
            i += slots
    except Exception:
        return None
    handler_va = None
    handler_data_va = None
    if flags & 0x3:
        try:
            handler_rva = r.u32(unwind_va + codes_end)
        except Exception:
            return None
        handler_va = r.base + handler_rva
        handler_data_va = unwind_va + codes_end + 4
    return UnwindInfo(
        va=unwind_va,
        version=version,
        flags=flags,
        prolog_size=prolog,
        frame_register=frame_reg,
        frame_offset=frame_off,
        codes=tuple(codes),
        handler_va=handler_va,
        handler_data_va=handler_data_va,
    )


def _unwind_slots(op: int, info: int) -> int:
    if op in (0, 2, 3):
        return 1
    if op == 1:
        return 2 if info == 0 else 3
    if op in (4, 6, 8):
        return 2
    if op in (5, 9):
        return 3
    return 0


def _in_function_range(r: _Reader, va: int, func_va: int, func_end: int) -> bool:
    return func_va <= va < func_end


def read_c_scope_table(
    project: Any,
    data_va: int,
    function_va: int,
    function_end: int,
    *,
    overlay: Any = None,
) -> Optional[CScopeTable]:
    r = _Reader(project, overlay)
    try:
        count = r.u32(data_va)
    except Exception:
        return None
    if count == 0 or count > MAX_SCOPES:
        return None
    try:
        raw = r.read(data_va + 4, count * 16)
    except Exception:
        return None
    out = CScopeTable(data_va)
    for i in range(count):
        begin, end, what, code = (
            int.from_bytes(raw[i * 16 + j : i * 16 + j + 4], "little") for j in (0, 4, 8, 12)
        )
        begin_va = r.base + begin
        end_va = r.base + end
        if begin > end:
            return None
        if begin == end:
            continue
        if not _in_function_range(r, begin_va, function_va, function_end) or not _in_function_range(
            r, end_va - 1, function_va, function_end
        ):
            return None
        if code == 0:
            finally_va = r.base + what
            if not r.mapped(finally_va):
                return None
            out.scopes.append(CScope(begin_va, end_va, finally_va, None, "finally"))
        else:
            target = r.base + code
            if not r.mapped(target):
                return None
            if what == 1:
                filter_va = None
            else:
                filter_va = r.base + what
                if not r.mapped(filter_va):
                    return None
            out.scopes.append(CScope(begin_va, end_va, filter_va, target, "except"))
    return out


_KNOWN_CATCH_FLAGS = 0x5F
_CXX_PLAIN = 0x19930520
_CXX_SPEC = 0x19930521
_CXX_FLAGS = 0x19930522


def _read_cxx_third(r: _Reader, table_va: int, function_va: int) -> Optional[CxxFunctionInfo]:
    try:
        raw = r.read(table_va, 40)
    except Exception:
        return None
    def u32(o: int) -> int:
        return int.from_bytes(raw[o : o + 4], "little")
    def i32(o: int) -> int:
        return int.from_bytes(raw[o : o + 4], "little", signed=True)
    magic = u32(0) & 0x1FFFFFFF
    if magic < _CXX_PLAIN or magic > _CXX_FLAGS:
        return None
    state_count = i32(4)
    state_table_rva = u32(8)
    try_count = u32(12)
    try_table_rva = u32(16)
    place_count = u32(20)
    place_table_rva = u32(24)
    spec_rva = u32(32)
    flags = u32(36) if magic >= _CXX_FLAGS else 0
    if state_count < 0 or max(state_count, try_count, place_count) > MAX_ENTRIES:
        return None
    out = CxxFunctionInfo(table_va, function_va, 3)
    out.noexcept_ = bool(flags & 4)
    out.asynchronous = not bool(flags & 1)
    out.supported = magic < _CXX_SPEC or spec_rva == 0
    try:
        states_raw = r.read(r.base + state_table_rva, state_count * 8) if state_count else b""
        places_raw = r.read(r.base + place_table_rva, place_count * 8) if place_count else b""
        tries_raw = r.read(r.base + try_table_rva, try_count * 20) if try_count else b""
    except Exception:
        return None
    for i in range(state_count):
        nxt = int.from_bytes(states_raw[i * 8 : i * 8 + 4], "little", signed=True)
        code_rva = int.from_bytes(states_raw[i * 8 + 4 : i * 8 + 8], "little")
        out.states.append(CxxState(nxt, r.base + code_rva if code_rva else 0))
    for i in range(place_count):
        begin = int.from_bytes(places_raw[i * 8 : i * 8 + 4], "little")
        state = int.from_bytes(places_raw[i * 8 + 4 : i * 8 + 8], "little", signed=True)
        out.places.append(CxxPlace(r.base + begin, state))
    for i in range(try_count):
        o = i * 20
        low = int.from_bytes(tries_raw[o : o + 4], "little", signed=True)
        high = int.from_bytes(tries_raw[o + 4 : o + 8], "little", signed=True)
        last = int.from_bytes(tries_raw[o + 8 : o + 12], "little", signed=True)
        ncat = int.from_bytes(tries_raw[o + 12 : o + 16], "little")
        cat_rva = int.from_bytes(tries_raw[o + 16 : o + 20], "little")
        if ncat > MAX_ENTRIES:
            return None
        try:
            cat_raw = r.read(r.base + cat_rva, ncat * 20) if ncat else b""
        except Exception:
            return None
        tr = CxxTry(low, high, last)
        for j in range(ncat):
            c = j * 20
            tr.catches.append(
                CxxCatch(
                    code_va=r.base + int.from_bytes(cat_raw[c + 12 : c + 16], "little"),
                    type_va=r.base + int.from_bytes(cat_raw[c + 4 : c + 8], "little"),
                    how=int.from_bytes(cat_raw[c : c + 4], "little"),
                    object=int.from_bytes(cat_raw[c + 8 : c + 12], "little"),
                )
            )
        out.tries.append(tr)
    if not _cxx_is_sound(r, out):
        return None
    return out


class _Cursor:
    def __init__(self, r: _Reader, start_va: int):
        self.r = r
        self.pos = start_va

    def take_u8(self) -> int:
        v = self.r.u8(self.pos)
        self.pos += 1
        return v

    def take_u32(self) -> int:
        v = self.r.u32(self.pos)
        self.pos += 4
        return v

    def read_packed(self) -> int:
        first = self.take_u8()
        more = 0
        while more < 4 and (first >> more) & 1:
            more += 1
        if more >= 4:
            return self.take_u32()
        out = first
        for k in range(1, more + 1):
            out |= self.take_u8() << (8 * k)
        return out >> (more + 1)


def _read_cxx_fourth(r: _Reader, table_va: int, function_va: int, function_end: int) -> Optional[CxxFunctionInfo]:
    cur = _Cursor(r, table_va)
    try:
        header = cur.take_u8()
    except Exception:
        return None
    has = lambda bit: bool(header & bit)
    if has(0x80) or not has(0x08 | 0x40):
        return None
    try:
        if has(0x04):
            cur.read_packed()
        states_rva = cur.take_u32() if has(0x08) else 0
        tries_rva = cur.take_u32() if has(0x10) else 0
        places_rva = cur.take_u32()
        states_va = r.base + states_rva if states_rva else 0
        tries_va = r.base + tries_rva if tries_rva else 0
        places_va = r.base + places_rva if places_rva else 0
        if has(0x02):
            seg = _Cursor(r, places_va)
            left = seg.read_packed()
            places_va = 0
            for _ in range(left):
                begin = seg.take_u32()
                tbl = seg.take_u32()
                if r.base + begin == function_va:
                    places_va = r.base + tbl if tbl else 0
    except Exception:
        return None
    out = CxxFunctionInfo(table_va, function_va, 4)
    out.noexcept_ = has(0x40)
    out.asynchronous = not has(0x20)
    out.supported = True
    out.describes_handler = has(0x01)
    try:
        if states_va and not _read_packed_states(r, states_va, out):
            return None
        if tries_va and not _read_packed_tries(r, tries_va, out):
            return None
        if places_va and function_end > function_va and not _read_packed_places(r, places_va, function_va, function_end, out):
            return None
    except Exception:
        return None
    if not _cxx_is_sound(r, out):
        return None
    return out


def _read_packed_states(r: _Reader, va: int, out: CxxFunctionInfo) -> bool:
    cur = _Cursor(r, va)
    count = cur.read_packed()
    if count == 0 or count > MAX_ENTRIES:
        return False
    known: Dict[int, int] = {}
    first = cur.pos
    for k in range(count):
        begin = cur.pos - first
        what = cur.read_packed()
        back = what >> 2
        action = what & 3
        st = CxxState(-1)
        if back <= begin:
            if begin - back not in known:
                return False
            st.next = known[begin - back]
        if action != 0:
            st.destructor_va = r.base + cur.take_u32()
        if action in (1, 2):
            st.given = "object" if action == 1 else "pointer"
            st.offset = cur.read_packed()
        known[begin] = k
        out.states.append(st)
    return True


def _read_packed_catches(r: _Reader, va: int, out: List[CxxCatch]) -> bool:
    cur = _Cursor(r, va)
    count = cur.read_packed()
    if count > MAX_ENTRIES:
        return False
    for _ in range(count):
        header = cur.take_u8()
        has = lambda bit: bool(header & bit)
        if has(0xC0):
            return False
        c = CxxCatch(code_va=0)
        if has(0x01):
            c.how = cur.read_packed()
        if has(0x02):
            c.type_va = r.base + cur.take_u32()
        if has(0x04):
            c.object = cur.read_packed()
        c.code_va = r.base + cur.take_u32()
        nplaces = (header >> 4) & 3
        places = [0, 0]
        for k in range(nplaces):
            p = cur.take_u32() if has(0x08) else cur.read_packed()
            places[k] = r.base + p if p else 0
        c.places = (places[0], places[1])
        out.append(c)
    return True


def _read_packed_tries(r: _Reader, va: int, out: CxxFunctionInfo) -> bool:
    cur = _Cursor(r, va)
    count = cur.read_packed()
    if count > MAX_ENTRIES:
        return False
    for _ in range(count):
        low = cur.read_packed()
        high = cur.read_packed()
        last = cur.read_packed()
        catches: List[CxxCatch] = []
        if not _read_packed_catches(r, r.base + cur.take_u32(), catches):
            return False
        out.tries.append(CxxTry(low, high, last, catches))
    return True


def _read_packed_places(r: _Reader, va: int, function_va: int, function_end: int, out: CxxFunctionInfo) -> bool:
    cur = _Cursor(r, va)
    count = cur.read_packed()
    if count > MAX_ENTRIES:
        return False
    place = function_va
    for _ in range(count):
        place += cur.read_packed()
        state = cur.read_packed() - 1
        if place <= function_end:
            out.places.append(CxxPlace(place, state))
    return count == 0 or bool(out.places)


def _cxx_is_sound(r: _Reader, out: CxxFunctionInfo) -> bool:
    states = len(out.states)
    for k, st in enumerate(out.states):
        if st.next < -1 or st.next >= k:
            return False
        if st.destructor_va and not r.mapped(st.destructor_va):
            return False
    places = out.places
    if any(places[i].begin_va > places[i + 1].begin_va for i in range(len(places) - 1)):
        return False
    if any(p.state < -1 or p.state >= states for p in places):
        return False
    for tr in out.tries:
        if not (0 <= tr.low <= tr.high < tr.last < states):
            return False
        for c in tr.catches:
            if not r.mapped(c.code_va):
                return False
            if c.how & ~_KNOWN_CATCH_FLAGS:
                return False
            if c.type_va and not r.mapped(c.type_va):
                return False
            if any(p and not r.mapped(p) for p in c.places):
                return False
    return True


def read_cxx_function(
    project: Any,
    handler_data_va: int,
    function_va: int,
    function_end: int,
    *,
    overlay: Any = None,
) -> Optional[CxxFunctionInfo]:
    r = _Reader(project, overlay)
    try:
        table_rva = r.u32(handler_data_va)
    except Exception:
        return None
    if table_rva == 0:
        return None
    table_va = r.base + table_rva
    return _read_cxx_third(r, table_va, function_va) or _read_cxx_fourth(r, table_va, function_va, function_end)


def read_call_sites(data: bytes, function_size: int) -> Optional[CallSiteTable]:
    """Parse a GCC/Clang LSDA call-site table (``__gxx_personality_v0`` style)."""
    pos = 0

    def take_u8() -> int:
        nonlocal pos
        if pos >= len(data):
            raise ValueError
        v = data[pos]
        pos += 1
        return v

    def take_u32() -> int:
        nonlocal pos
        if pos + 4 > len(data):
            raise ValueError
        v = int.from_bytes(data[pos : pos + 4], "little")
        pos += 4
        return v

    def uleb() -> int:
        nonlocal pos
        out = 0
        shift = 0
        while shift < 32:
            if pos >= len(data):
                raise ValueError
            b = data[pos]
            pos += 1
            out |= (b & 0x7F) << shift
            if not (b & 0x80):
                return out
            shift += 7
        raise ValueError

    try:
        if take_u8() != 0xFF:  # default landing pad must be function start
            return None
        types = take_u8()
        if types != 0xFF:
            uleb()
        enc = take_u8()
    except ValueError:
        return None
    if enc == 0xFF:
        return CallSiteTable(True) if types == 0x9B else None
    if enc not in (0x01, 0x03):
        return CallSiteTable(True) if types == 0x9B else None

    def number() -> int:
        return uleb() if enc == 0x01 else take_u32()

    try:
        length = uleb()
    except ValueError:
        return None
    end = pos + length
    out = CallSiteTable(True)
    before = 0
    try:
        while pos < end:
            begin = number()
            size = number()
            landing = number()
            uleb()  # action table index
            if pos > end or begin < before or begin + size > function_size or landing >= function_size:
                out.sound = False
                break
            before = begin + size
            out.sites.append((begin, size, landing))
    except ValueError:
        out.sound = False
    return out


def read_function_info(project: Any, va: int, *, overlay: Any = None) -> Optional["FunctionSehInfo"]:
    base = int(project.image_base)
    row = None
    for entry in project.pdata_entries:
        if entry.start_va <= va < entry.end_va or entry.start_va == va:
            row = entry
            break
    if row is None:
        return None
    func_va, func_end, unwind_va = int(row.start_va), int(row.end_va), int(row.unwind_va)
    unwind = read_unwind_info(project, unwind_va, overlay=overlay)
    out = FunctionSehInfo(function_va=func_va, function_end=func_end, unwind=unwind)
    if unwind is None or unwind.handler_data_va is None:
        return out
    out.handler_va = unwind.handler_va
    out.c_scopes = read_c_scope_table(project, unwind.handler_data_va, func_va, func_end, overlay=overlay)
    if out.c_scopes is None:
        out.cxx = read_cxx_function(project, unwind.handler_data_va, func_va, func_end, overlay=overlay)
    return out


@dataclass
class FunctionSehInfo:
    function_va: int
    function_end: int
    unwind: Optional[UnwindInfo] = None
    handler_va: Optional[int] = None
    c_scopes: Optional[CScopeTable] = None
    cxx: Optional[CxxFunctionInfo] = None

    @property
    def kind(self) -> Optional[str]:
        if self.c_scopes is not None:
            return "c_specific"
        if self.cxx is not None:
            return "cxx"
        return None

    @property
    def is_noexcept(self) -> bool:
        return bool(self.cxx and self.cxx.noexcept_)

    def steps_at(self, pc: int) -> List[UnwindStep]:
        if self.c_scopes is not None:
            return self.c_scopes.steps_at(pc)
        if self.cxx is not None:
            return self.cxx.steps_after(pc)
        return []

    def catches(self) -> bool:
        return bool((self.c_scopes and self.c_scopes.catches()) or (self.cxx and self.cxx.catches()))
