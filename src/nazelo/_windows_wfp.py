"""SID-scoped Windows Filtering Platform deny rules for native sandboxes.

Uses persistent rules so a supervisor crash cannot remove networking controls
before KILL_ON_JOB_CLOSE has finished terminating the workload. Normal cleanup
deletes only this run's four filters and its unique sublayer.
"""
from __future__ import annotations

import ctypes as C
import uuid
from ctypes import wintypes as W


class GUID(C.Structure):
    _fields_ = [("data1", W.DWORD), ("data2", W.WORD), ("data3", W.WORD),
                ("data4", C.c_ubyte * 8)]

    @classmethod
    def parse(cls, value):
        return cls.from_buffer_copy(uuid.UUID(value).bytes_le)


class Display(C.Structure):
    _fields_ = [("name", W.LPWSTR), ("description", W.LPWSTR)]


class Blob(C.Structure):
    _fields_ = [("size", W.DWORD), ("data", C.c_void_p)]


class ValueData(C.Union):
    _fields_ = [("uint8", C.c_ubyte), ("uint16", W.WORD), ("uint32", W.DWORD),
                ("pointer", C.c_void_p)]


class Value(C.Structure):
    _anonymous_ = ("data",)
    _fields_ = [("type", C.c_int), ("data", ValueData)]


class Condition(C.Structure):
    _fields_ = [("key", GUID), ("match", C.c_int), ("value", Value)]


class Action(C.Structure):
    _fields_ = [("type", W.DWORD), ("key", GUID)]


class Context(C.Union):
    _fields_ = [("raw", C.c_uint64), ("key", GUID)]


class Filter(C.Structure):
    _fields_ = [("key", GUID), ("display", Display), ("flags", W.DWORD),
                ("provider", C.c_void_p), ("data", Blob), ("layer", GUID),
                ("sublayer", GUID), ("weight", Value), ("count", W.DWORD),
                ("conditions", C.POINTER(Condition)), ("action", Action),
                ("context", Context), ("reserved", C.c_void_p),
                ("id", C.c_uint64), ("effective_weight", Value)]


class Sublayer(C.Structure):
    _fields_ = [("key", GUID), ("display", Display), ("flags", W.DWORD),
                ("provider", C.c_void_p), ("data", Blob), ("weight", W.WORD)]


def _check(status, operation):
    if status:
        raise OSError(status, f"{operation} failed (0x{status:08x}); "
                      "native Windows isolation requires permission to install SID-scoped "
                      "WFP rules")


class DenyNetwork:
    def __init__(self, sid):
        self.api = C.WinDLL("fwpuclnt", use_last_error=True)
        self.engine = W.HANDLE()
        self.ids = []
        self.sublayer = GUID.parse(str(uuid.uuid4()))
        self.added_sublayer = False
        self.api.FwpmEngineOpen0.argtypes = [
            W.LPCWSTR, W.DWORD, C.c_void_p, C.c_void_p, C.POINTER(W.HANDLE)]
        self.api.FwpmSubLayerAdd0.argtypes = [W.HANDLE, C.POINTER(Sublayer), C.c_void_p]
        self.api.FwpmFilterAdd0.argtypes = [
            W.HANDLE, C.POINTER(Filter), C.c_void_p, C.POINTER(C.c_uint64)]
        self.api.FwpmFilterDeleteById0.argtypes = [W.HANDLE, C.c_uint64]
        self.api.FwpmSubLayerDeleteByKey0.argtypes = [W.HANDLE, C.POINTER(GUID)]
        self.api.FwpmEngineClose0.argtypes = [W.HANDLE]
        self.api.FwpmTransactionBegin0.argtypes = [W.HANDLE, W.DWORD]
        self.api.FwpmTransactionCommit0.argtypes = [W.HANDLE]
        self.api.FwpmTransactionAbort0.argtypes = [W.HANDLE]
        for name in ("FwpmEngineOpen0", "FwpmSubLayerAdd0", "FwpmFilterAdd0",
                     "FwpmFilterDeleteById0", "FwpmSubLayerDeleteByKey0", "FwpmEngineClose0",
                     "FwpmTransactionBegin0", "FwpmTransactionCommit0", "FwpmTransactionAbort0"):
            getattr(self.api, name).restype = W.DWORD
        _check(self.api.FwpmEngineOpen0(None, 10, None, None, C.byref(self.engine)), "Open WFP")
        transaction = False
        try:
            _check(self.api.FwpmTransactionBegin0(self.engine, 0), "Begin WFP transaction")
            transaction = True
            sublayer = Sublayer()
            sublayer.key = self.sublayer
            sublayer.display.name = "naZelo native isolation"
            sublayer.flags = 1  # persistent
            sublayer.weight = 0xFFFF
            _check(self.api.FwpmSubLayerAdd0(self.engine, C.byref(sublayer), None),
                   "Add WFP sublayer")
            condition = Condition()
            condition.key = GUID.parse("71bc78fa-f17c-4997-a602-6abb261f351c")
            condition.match = 0
            condition.value.type = 13  # FWP_SID
            condition.value.pointer = sid.value
            for layer in (
                "c38d57d1-05a7-4c33-904f-7fbceee60e82",  # AUTH_CONNECT v4
                "4a72393b-319f-44bc-84c3-ba54dcb3b6b4",  # AUTH_CONNECT v6
                "e1cd9fe7-f4b5-4273-96c0-592e487b8650",  # RECV_ACCEPT v4
                "a3b42c97-9f04-4672-b87e-cee9c483257f",  # RECV_ACCEPT v6
            ):
                rule = Filter()
                rule.key = GUID.parse(str(uuid.uuid4()))
                rule.display.name = "naZelo deny all IP for AppContainer SID"
                rule.flags = 1  # persistent, retained across supervisor failure
                rule.layer = GUID.parse(layer)
                rule.sublayer = self.sublayer
                rule.weight.type, rule.weight.uint8 = 1, 15
                rule.count = 1
                rule.conditions = C.pointer(condition)
                rule.action.type = 0x1001  # FWP_ACTION_BLOCK
                filter_id = C.c_uint64()
                _check(self.api.FwpmFilterAdd0(self.engine, C.byref(rule), None,
                                              C.byref(filter_id)), "Add WFP deny filter")
                self.ids.append(filter_id.value)
            _check(self.api.FwpmTransactionCommit0(self.engine), "Commit WFP deny filters")
            transaction = False
            self.added_sublayer = True
        except BaseException:
            if transaction:
                self.api.FwpmTransactionAbort0(self.engine)
            self.api.FwpmEngineClose0(self.engine)
            self.engine = W.HANDLE()
            raise

    def close(self):
        errors = []
        if self.engine:
            for filter_id in reversed(self.ids):
                status = self.api.FwpmFilterDeleteById0(self.engine, filter_id)
                if status:
                    errors.append(f"WFP filter {filter_id} removal failed: 0x{status:08x}")
            if self.added_sublayer:
                status = self.api.FwpmSubLayerDeleteByKey0(self.engine, C.byref(self.sublayer))
                if status:
                    errors.append(f"WFP sublayer removal failed: 0x{status:08x}")
            status = self.api.FwpmEngineClose0(self.engine)
            if status:
                errors.append(f"WFP engine close failed: 0x{status:08x}")
            self.engine = W.HANDLE()
        return errors
