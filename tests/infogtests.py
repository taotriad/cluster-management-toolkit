#! /usr/bin/env python3

# Requires: python3 (>= 3.11)
#
# Copyright the Cluster Management Toolkit for Kubernetes contributors.
# SPDX-License-Identifier: MIT

import copy
from datetime import datetime, UTC
from pathlib import PurePath
import sys
from typing import Any
import yaml

from clustermanagementtoolkit import cmtlib

from clustermanagementtoolkit.cmtpaths import DEFAULT_THEME_FILE

from clustermanagementtoolkit.cmttypes import deep_get, deep_set, DictPath, FilePath, StatusGroup

from clustermanagementtoolkit.ansithemeprint import ANSIThemeStr
from clustermanagementtoolkit.ansithemeprint import ansithemeprint, init_ansithemeprint

from clustermanagementtoolkit import curses_helper

from clustermanagementtoolkit import infogetters

TEST_DIR = FilePath(PurePath(__file__).parent).joinpath("testpaths")

# unit-tests for infogetters.py


def yaml_dump(data: Any, base_indent: int = 4) -> str:
    result = ""
    dump = yaml.dump(data)
    for line in dump.splitlines():
        result += f"{' '.ljust(base_indent)}{line}\n"
    return result


def test_process_value(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    curses_helper.read_theme(configthemefile=DEFAULT_THEME_FILE,
                             defaultthemefile=DEFAULT_THEME_FILE)

    fun = infogetters.process_value

    if result:
        # Indata format:
        # (value, vtype, kwargs, expected_result, expected_exception)
        testdata: tuple = (
            (None, "str", {}, "", None),
            ("foo\nbar", "str", {}, "foo\\nbar", None),
            ("\\\"foo\\\"", "str", {"replace_quotes": "pretty"}, "“foo“", None),
            ("\\\"foo\\\"", "str", {"replace_quotes": "same"}, "\"foo\"", None),
            (1, "str", {}, 1, None),
            (1.0, "float", {}, "1.0", None),
            (1, "int", {}, "1", None),
            (True, "bool", {}, "True", None),
            ((1, 2, 3), "int", {"action": "sum"}, 6, None),
            ([1, 2, 3], "int", {"action": "sum"}, 6, None),
            ((1, 2, 3), "int", {}, ["1", "2", "3"], None),
            ("3", "cpu_usage", {}, "3000.0", None),
            (["3", "5"], "cpu_usage", {"action": "sum"}, "8000.0", None),
            ("3", "cpu_usage_round", {}, "3", None),
            ("15985472Ki", "mem_usage", {}, "15.2GiB", None),
            (["15985472Ki", "15909864Ki"], "mem_usage", {"action": "sum"}, "30.4GiB", None),
            (358255783, "disk_usage", {}, "341MiB", None),
            (None, "len", {}, "0", None),
            ("foobar", "len", {}, "6", None),
            ([1, 2], "len", {}, "2", None),
            (1, "unix_timestamp", {}, datetime.fromtimestamp(1, tz=UTC), None),
            ("1970-01-01 02:00:00+00:00", "timestamp", {},
             datetime.strptime("1970-01-01 02:00:00+00:00", "%Y-%m-%d %H:%M:%S%z"), None),
            (-1, "timestamp", {},
             datetime.strptime("0001-01-02 00:00:00+00:00", "%Y-%m-%d %H:%M:%S%z"), None),
            (["1970-01-01 02:00:00", "1970-01-02 02:00:00"], "timestamp", {"action": "earliest"},
             datetime.strptime("1970-01-01 02:00:00+00:00", "%Y-%m-%d %H:%M:%S%z"), None),
            (["1970-01-02 02:00:00", "1970-01-01 02:00:00"], "timestamp", {"action": "earliest"},
             datetime.strptime("1970-01-01 02:00:00+00:00", "%Y-%m-%d %H:%M:%S%z"), None),
            (["1970-01-01 02:00:00", "1970-01-02 02:00:00"], "timestamp", {"action": "latest"},
             datetime.strptime("1970-01-02 02:00:00+00:00", "%Y-%m-%d %H:%M:%S%z"), None),
            (["1970-01-02 02:00:00", "1970-01-01 02:00:00"], "timestamp", {"action": "latest"},
             datetime.strptime("1970-01-02 02:00:00+00:00", "%Y-%m-%d %H:%M:%S%z"), None),
            (["1970-01-01 02:00:00", None], "timestamp", {"action": "latest"},
             datetime.strptime("1970-01-01 02:00:00+00:00", "%Y-%m-%d %H:%M:%S%z"), None),
            (["1970-01-01 02:00:00", -1], "timestamp", {"action": "latest"},
             datetime.strptime("1970-01-01 02:00:00+00:00", "%Y-%m-%d %H:%M:%S%z"), None),
            (["answer", 42], ["raw", "raw"], {}, ["answer", 42], None),
            (["answer", 42], [], {}, ["answer", 42], None),
            (["answer", "fortytwo"], ["name", "name"], {}, ["answer", "fortytwo"], None),
            (("Pod", ""), ["kind", "api_group"], {}, ("Pod", ""), None),
            (("Pod", "v1"), ["kind", "api_group"], {}, ("Pod", ""), None),
            (("DaemonSet", "apps"), ["kind", "api_group"], {}, ("DaemonSet", ""), None),
            (("DaemonSet", "apps/v1"), ["kind", "api_group"], {}, ("DaemonSet", ""), None),
            (("Tensorboard", "tensorboard.kubeflow.org/v1"), ["kind", "api_group"], {},
             ("Tensorboard", "tensorboard.kubeflow.org"), None),
            (["answer", "unknown"], ["name", "skip"], {}, ["answer", ""], None),
            (["answer", "unknown"], ["unknown", "skip"], {}, None, ValueError),
            ("foo", "raw", {}, "foo", None),
            (42, "raw", {}, 42, None),
            (":", "separator", {}, ":", None),
            (":", "unknown", {}, None, ValueError),
        )

        for value, vtype, kwargs, expected_result, expected_exception in testdata:
            try:
                tmp = fun(value, vtype, **kwargs)
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"            value: {value}\n" \
                              f"            vtype: {vtype}\n" \
                              f"           result: {tmp} (type: {type(tmp)})\n" \
                              f"  expected result: {expected_result} " \
                              f"(type: {type(expected_result)})\n" \
                              "           kwargs:\n" \
                              f"{yaml_dump(kwargs, base_indent=17)}"
                    result = False
                    break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"            value: {value}\n" \
                                  f"            vtype: {vtype}\n" \
                                  f"        exception: {type(e)}\n" \
                                  f"          message: {str(e)}\n" \
                                  f"         expected: {expected_exception}\n" \
                                  "           kwargs:\n" \
                                  f"{yaml_dump(kwargs, base_indent=17)}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"            value: {value}\n" \
                              f"            vtype: {vtype}\n" \
                              f"        exception: {type(e)}\n" \
                              f"          message: {str(e)}\n" \
                              f"  expected result: {expected_result}\n" \
                              "           kwargs:\n" \
                              f"{yaml_dump(kwargs, base_indent=17)}"
                    result = False
                    break
    return message, result


def test_filter_data(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = infogetters.filter_data

    if result:
        # Indata format:
        # (filters, obj, caller_obj, deleted, expected_result, expected_exception)
        testdata: tuple = (
            # The required keys do not exist in the object; fail.
            (
                {
                    "foo": {
                        # Only allow if all conditions match.
                        "allow": [
                            {
                                "key": "bar",
                                "values": [
                                    "1", "2", "3",
                                ],
                            },
                            {
                                "key": "baz",
                                "values": [
                                    "a",
                                ],
                            },
                        ],
                        "enabled": True,
                        "source": "object",
                    },
                }, {  # Caller data.
                    "bla": {},
                },
                {},  # We're getting the data from the object, not the source.
                False,  # Not deleted
                None,  # No data returned.
                None),
            # The required keys exists in the object, but have the wrong values; fail.
            (
                {
                    "foo": {
                        # Only allow if all conditions match.
                        "allow": [
                            {
                                "key": "bar",
                                "values": [
                                    "1", "2", "3",
                                ],
                            },
                            {
                                "key": "baz",
                                "values": [
                                    "a",
                                ],
                            },
                        ],
                        "enabled": True,
                        "source": "object",
                    },
                },
                {  # Caller data.
                    "bar": "42",
                    "baz": "b",
                },
                {},  # We're getting the data from the object, not the source.
                False,  # Not deleted
                None,  # No data returned.
                None),
            # The required keys exists in the object, and have accepted values; pass.
            (
                {
                    "foo": {
                        # Only allow if all conditions match.
                        "allow": [
                            {
                                "key": "bar",
                                "values": [
                                    "1", "2", "3",
                                ],
                            },
                            {
                                "key": "baz",
                                "values": [
                                    "a",
                                ],
                            },
                        ],
                        "enabled": True,
                        "source": "object",
                    },
                }, {  # Object data.
                    "bar": "1",
                    "baz": "a",
                },
                {},  # We're getting the data from the object, not the source.
                False,  # Not deleted
                {
                    "ref": {
                        "bar": "1",
                        "baz": "a",
                    },
                    "__deleted": False,
                    "__uid": None,
                },
                None),
            # The blocked key / values combination exists in the object; filter.
            (
                {
                    "foo": {
                        # Only block if all conditions match.
                        "block": [
                            {
                                "key": "bar",
                                "values": [
                                    "1", "2", "3",
                                ],
                            },
                            {
                                "key": "baz",
                                "values": [
                                    "a",
                                ],
                            },
                        ],
                        "enabled": True,
                        "source": "object",
                    },
                }, {  # Object data.
                    "bar": "1",
                    "baz": "a",
                },
                {},  # We're getting the data from the object, not the source.
                False,  # Not deleted
                None,
                None),
            # The blocked key / values combination do not exist in the object; allow.
            (
                {
                    "foo": {
                        # Only block if all conditions match.
                        "block": [
                            {
                                "key": "bar",
                                "values": [
                                    "1", "2", "3",
                                ],
                            },
                            {
                                "key": "baz",
                                "values": [
                                    "a",
                                ],
                            },
                        ],
                        "enabled": True,
                        "source": "object",
                    },
                }, {  # Object data.
                    "bar": "4",
                    "baz": "b",
                },
                {},  # We're getting the data from the object, not the source.
                False,  # Not deleted
                {
                    "ref": {
                        "bar": "4",
                        "baz": "b",
                    },
                    "__deleted": False,
                    "__uid": None,
                },
                None),
            # The filter is disabled; allow.
            (
                {
                    "foo": {
                        # Only block if all conditions match.
                        "block": [
                            {
                                "key": "bar",
                                "values": [
                                    "1", "2", "3",
                                ],
                            },
                            {
                                "key": "baz",
                                "values": [
                                    "a",
                                ],
                            },
                        ],
                        "enabled": False,
                        "source": "object",
                    },
                }, {  # Object data.
                    "bar": "1",
                    "baz": "a",
                },
                {},  # We're getting the data from the object, not the source.
                False,  # Not deleted
                {
                    "ref": {
                        "bar": "1",
                        "baz": "a",
                    },
                    "__deleted": False,
                    "__uid": None,
                },
                None),
            # The required keys exists in the caller, and have accepted values; pass.
            (
                {
                    "foo": {
                        # Only allow if all conditions match.
                        "allow": [
                            {
                                "key": "bar",
                                "values": [
                                    "2",
                                ],
                            },
                        ],
                        "enabled": True,
                        "source": "caller",
                    },
                }, {  # Object data.
                    "bar": "1",
                    "baz": "a",
                },
                {
                    "bar": "2",
                },  # We're getting the data from the object, not the source.
                False,  # Not deleted
                {
                    "bar": "2",
                    "ref": {
                        "bar": "1",
                        "baz": "a",
                    },
                    "__deleted": False,
                    "__uid": None,
                },
                None),
        )

        for filters, obj, caller_obj, deleted, expected_result, expected_exception in testdata:
            try:
                tmp = fun(filters=filters, obj=obj, caller_obj=caller_obj, deleted=deleted)
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          filters: {filters}\n" \
                              f"           result: {tmp} (type: {type(tmp)})\n" \
                              f"  expected result: {expected_result} " \
                              f"(type: {type(expected_result)})\n"
                    result = False
                    break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"          filters: {filters}\n" \
                                  f"        exception: {type(e)}\n" \
                                  f"          message: {str(e)}\n" \
                                  f"         expected: {expected_exception}\n"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          filters: {filters}\n" \
                              f"        exception: {type(e)}\n" \
                              f"          message: {str(e)}\n" \
                              f"  expected result: {expected_result}\n"
                    result = False
                    break
    return message, result


def test_transform_filter(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = infogetters.transform_filter

    if result:
        # Indata format:
        # (transformations, value, expected_result, expected_exception)
        testdata: tuple = (
            ("foo", {}, "foo", None),
            ("foo", {"foo": "bar"}, "bar", None),
            ("foo", {"baz": "bar"}, "foo", None),
        )

        for value, transformations, expected_result, expected_exception in testdata:
            try:
                tmp = fun(value, transformations)
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"            value: {value}\n" \
                              f"           result: {tmp} (type: {type(tmp)})\n" \
                              f"  expected result: {expected_result} " \
                              f"(type: {type(expected_result)})\n" \
                              "  transformations:\n" \
                              f"{yaml_dump(transformations, base_indent=17)}"
                    result = False
                    break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"            value: {value}\n" \
                                  f"        exception: {type(e)}\n" \
                                  f"          message: {str(e)}\n" \
                                  f"         expected: {expected_exception}\n" \
                                  "  transformations:\n" \
                                  f"{yaml_dump(transformations, base_indent=17)}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"            value: {value}\n" \
                              f"        exception: {type(e)}\n" \
                              f"          message: {str(e)}\n" \
                              f"  expected result: {expected_result}\n" \
                              "  transformations:\n" \
                              f"{yaml_dump(transformations, base_indent=17)}"
                    result = False
                    break
    return message, result


def test_when_filter(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = infogetters.when_filter

    if result:
        # Indata format:
        # (path, item, key, value, expected_result, expected_exception)
        testdata: tuple = (
            (
                # No rules
                {
                    "when": [],
                }, {
                    "foo": "bar",
                },
                None,
                None,
                True,
                None,
            ),
            (
                # key and value not set, when rule missing key
                {
                    "when": [
                        {},
                    ],
                }, {
                    "foo": "bar",
                },
                None,
                None,
                None,
                ValueError,
            ),
            (
                # No matching key
                {
                    "when": [
                        {
                            "key": "type",
                            "eq": "Ready",
                        },
                    ],
                }, {
                    "foo": "bar",
                },
                None,
                None,
                False,
                None,
            ),
            (
                # Matching key, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "eq": "Ready",
                        },
                    ],
                }, {
                    "type": "Available",
                },
                None,
                None,
                False,
                None,
            ),
            (
                # Value supplied separately
                {
                    "when": [
                        {
                            "key": "type",
                            "eq": "Ready",
                        },
                    ],
                },
                None,
                None,
                "Ready",
                True,
                None,
            ),
            (
                # None, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "none": "type",
                        },
                    ],
                }, {
                    "type": None,
                },
                None,
                None,
                True,
                None,
            ),
            (
                # None, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "none": "type",
                        },
                    ],
                }, {
                    "type": "Ready",
                },
                None,
                None,
                False,
                None,
            ),
            (
                # Not None, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "notnone": "type",
                        },
                    ],
                }, {
                    "type": "Ready",
                },
                None,
                None,
                True,
                None,
            ),
            (
                # Not None, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "notnone": "type",
                        },
                    ],
                }, {
                    "type": None,
                },
                None,
                None,
                False,
                None,
            ),
            (
                # eq, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "eq": 0,
                        },
                    ],
                }, {
                    "type": 0,
                },
                None,
                None,
                True,
                None,
            ),
            (
                # eq, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "eq": 1,
                        },
                    ],
                }, {
                    "type": 0,
                },
                None,
                None,
                False,
                None,
            ),
            (
                # ne, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "ne": 1,
                        },
                    ],
                }, {
                    "type": 0,
                },
                None,
                None,
                True,
                None,
            ),
            (
                # ne, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "ne": 0,
                        },
                    ],
                }, {
                    "type": 0,
                },
                None,
                None,
                False,
                None,
            ),
            (
                # lt, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "lt": 1,
                        },
                    ],
                }, {
                    "type": 0,
                },
                None,
                None,
                True,
                None,
            ),
            (
                # lt, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "lt": 0,
                        },
                    ],
                }, {
                    "type": 0,
                },
                None,
                None,
                False,
                None,
            ),
            (
                # lte, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "lte": 1,
                        },
                    ],
                }, {
                    "type": 0,
                },
                None,
                None,
                True,
                None,
            ),
            (
                # lte, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "lte": 0,
                        },
                    ],
                }, {
                    "type": 0,
                },
                None,
                None,
                True,
                None,
            ),
            (
                # lte, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "lte": 0,
                        },
                    ],
                }, {
                    "type": 1,
                },
                None,
                None,
                False,
                None,
            ),
            (
                # gt, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "gt": 0,
                        },
                    ],
                }, {
                    "type": 1,
                },
                None,
                None,
                True,
                None,
            ),
            (
                # gt, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "gt": 0,
                        },
                    ],
                }, {
                    "type": 0,
                },
                None,
                None,
                False,
                None,
            ),
            (
                # gte, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "gte": 0,
                        },
                    ],
                }, {
                    "type": 1,
                },
                None,
                None,
                True,
                None,
            ),
            (
                # gte, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "gte": 0,
                        },
                    ],
                }, {
                    "type": 0,
                },
                None,
                None,
                True,
                None,
            ),
            (
                # gte, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "gte": 1,
                        },
                    ],
                }, {
                    "type": 0,
                },
                None,
                None,
                False,
                None,
            ),
            (
                # in, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "in": [0, 1, 2],
                        },
                    ],
                }, {
                    "type": 1,
                },
                None,
                None,
                True,
                None,
            ),
            (
                # in, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "in": [0, 1, 2],
                        },
                    ],
                }, {
                    "type": 3,
                },
                None,
                None,
                False,
                None,
            ),
            (
                # notin, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "notin": [0, 1, 2],
                        },
                    ],
                }, {
                    "type": 3,
                },
                None,
                None,
                True,
                None,
            ),
            (
                # notin, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "notin": [0, 1, 2],
                        },
                    ],
                }, {
                    "type": 1,
                },
                None,
                None,
                False,
                None,
            ),
            (
                # missing, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "missing": "type",
                        },
                    ],
                }, {
                    "type": "Ready",
                },
                None,
                None,
                False,
                None,
            ),
            (
                # missing, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "missing": "type",
                        },
                    ],
                }, {
                },
                None,
                None,
                True,
                None,
            ),
            (
                # notmissing, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "notmissing": "type",
                        },
                    ],
                }, {
                    "type": "Ready",
                },
                None,
                None,
                True,
                None,
            ),
            (
                # notmissing, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "notmissing": "type",
                        },
                    ],
                }, {
                },
                None,
                None,
                False,
                None,
            ),
            (
                # startswith, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "startswith": "foo",
                        },
                    ],
                }, {
                    "type": "foobar",
                },
                None,
                None,
                True,
                None,
            ),
            (
                # startswith, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "startswith": "foo",
                        },
                    ],
                }, {
                    "type": "barfoo",
                },
                None,
                None,
                False,
                None,
            ),
            (
                # endswith, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "endswith": "bar",
                        },
                    ],
                }, {
                    "type": "foobar",
                },
                None,
                None,
                True,
                None,
            ),
            (
                # endswith, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "endswith": "bar",
                        },
                    ],
                }, {
                    "type": "barfoo",
                },
                None,
                None,
                False,
                None,
            ),
            (
                # notstartswith, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "notstartswith": "bar",
                        },
                    ],
                }, {
                    "type": "foobar",
                },
                None,
                None,
                True,
                None,
            ),
            (
                # notstartswith, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "notstartswith": "bar",
                        },
                    ],
                }, {
                    "type": "barfoo",
                },
                None,
                None,
                False,
                None,
            ),
            (
                # notendswith, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "notendswith": "foo",
                        },
                    ],
                }, {
                    "type": "foobar",
                },
                None,
                None,
                True,
                None,
            ),
            (
                # notendswith, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "notendswith": "foo",
                        },
                    ],
                }, {
                    "type": "barfoo",
                },
                None,
                None,
                False,
                None,
            ),
            (
                # isdict, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "isdict": "type",
                        },
                    ],
                }, {
                    "type": {},
                },
                None,
                None,
                True,
                None,
            ),
            (
                # isdict, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "isdict": "type",
                        },
                    ],
                }, {
                    "type": 1,
                },
                None,
                None,
                False,
                None,
            ),
            (
                # notisdict, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "notisdict": "type",
                        },
                    ],
                }, {
                    "type": 1,
                },
                None,
                None,
                True,
                None,
            ),
            (
                # notisdict, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "notisdict": "type",
                        },
                    ],
                }, {
                    "type": {},
                },
                None,
                None,
                False,
                None,
            ),
            (
                # dicthaskey, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "dicthaskey": "foo",
                        },
                    ],
                }, {
                    "type": {
                        "foo": 1,
                        "bar": 2,
                    },
                },
                None,
                None,
                True,
                None,
            ),
            (
                # dicthaskey, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "dicthaskey": None,
                        },
                    ],
                }, {
                    "type": None,
                },
                None,
                None,
                True,
                None,
            ),
            (
                # dicthaskey, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "dicthaskey": "foo",
                        },
                    ],
                }, {
                    "type": {
                        "bar": 2,
                    },
                },
                None,
                None,
                False,
                None,
            ),
            (
                # dicthaskey, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "dicthaskey": "foo",
                        },
                    ],
                }, {
                    "type": None,
                },
                None,
                None,
                False,
                None,
            ),
            (
                # notdicthaskey, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "notdicthaskey": "foo",
                        },
                    ],
                }, {
                    "type": {
                        "bar": 2,
                    },
                },
                None,
                None,
                True,
                None,
            ),
            (
                # notdicthaskey, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "notdicthaskey": None,
                        },
                    ],
                }, {
                    "type": None,
                },
                None,
                None,
                True,
                None,
            ),
            (
                # notdicthaskey, condition met
                {
                    "when": [
                        {
                            "key": "type",
                            "notdicthaskey": "foo",
                        },
                    ],
                }, {
                    "type": None,
                },
                None,
                None,
                True,
                None,
            ),
            (
                # notdicthaskey, condition not met
                {
                    "when": [
                        {
                            "key": "type",
                            "notdicthaskey": "foo",
                        },
                    ],
                }, {
                    "type": {
                        "foo": 1,
                        "bar": 2,
                    },
                },
                None,
                None,
                False,
                None,
            ),
            (
                # key_eq, condition met
                {
                    "when": [
                        {
                            "key_eq": "foo",
                        },
                    ],
                },
                None,
                "foo",
                None,
                True,
                None,
            ),
            (
                # key_eq, condition not met
                {
                    "when": [
                        {
                            "key_eq": "foo",
                        },
                    ],
                },
                None,
                "bar",
                None,
                False,
                None,
            ),
            (
                # key_ne, condition met
                {
                    "when": [
                        {
                            "key_ne": "foo",
                        },
                    ],
                },
                None,
                "bar",
                None,
                True,
                None,
            ),
            (
                # key_ne, condition not met
                {
                    "when": [
                        {
                            "key_ne": "foo",
                        },
                    ],
                },
                None,
                "foo",
                None,
                False,
                None,
            ),
            (
                # key_in, condition met
                {
                    "when": [
                        {
                            "key_in": ["foo", "bar"],
                        },
                    ],
                },
                None,
                "bar",
                None,
                True,
                None,
            ),
            (
                # key_in, condition not met
                {
                    "when": [
                        {
                            "key_in": ["foo", "bar"],
                        },
                    ],
                },
                None,
                "baz",
                None,
                False,
                None,
            ),
            (
                # key_notin, condition met
                {
                    "when": [
                        {
                            "key_notin": ["foo", "bar"],
                        },
                    ],
                },
                None,
                "baz",
                None,
                True,
                None,
            ),
            (
                # key_notin, condition not met
                {
                    "when": [
                        {
                            "key_notin": ["foo", "bar"],
                        },
                    ],
                },
                None,
                "bar",
                None,
                False,
                None,
            ),
            (
                # key_startswith, condition met
                {
                    "when": [
                        {
                            "key_startswith": "foo",
                        },
                    ],
                },
                None,
                "foobar",
                None,
                True,
                None,
            ),
            (
                # key_startswith, condition not met
                {
                    "when": [
                        {
                            "key_startswith": "foo",
                        },
                    ],
                },
                None,
                "barfoo",
                None,
                False,
                None,
            ),
            (
                # key_notstartswith, condition met
                {
                    "when": [
                        {
                            "key_notstartswith": "foo",
                        },
                    ],
                },
                None,
                "barfoo",
                None,
                True,
                None,
            ),
            (
                # key_notstartswith, condition not met
                {
                    "when": [
                        {
                            "key_notstartswith": "foo",
                        },
                    ],
                },
                None,
                "foobar",
                None,
                False,
                None,
            ),
            (
                # key_endswith, condition met
                {
                    "when": [
                        {
                            "key_endswith": "foo",
                        },
                    ],
                },
                None,
                "barfoo",
                None,
                True,
                None,
            ),
            (
                # key_endswith, condition not met
                {
                    "when": [
                        {
                            "key_endswith": "foo",
                        },
                    ],
                },
                None,
                "foobar",
                None,
                False,
                None,
            ),
            (
                # key_notendswith, condition met
                {
                    "when": [
                        {
                            "key_notendswith": "foo",
                        },
                    ],
                },
                None,
                "foobar",
                None,
                True,
                None,
            ),
            (
                # key_notendswith, condition not met
                {
                    "when": [
                        {
                            "key_notendswith": "foo",
                        },
                    ],
                },
                None,
                "barfoo",
                None,
                False,
                None,
            ),
        )

        for when_path, item, key, value, expected_result, expected_exception in testdata:
            try:
                tmp = fun(when_path, item, key, value)
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"              key: {key}\n" \
                              f"            value: {value}\n" \
                              f"      when_filter: {deep_get(when_path, DictPath('when'))}\n" \
                              f"             item: {item}\n" \
                              f"           result: {tmp}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"        exception: {type(e)}\n" \
                                  f"          message: {str(e)}\n" \
                                  f"         expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"        exception: {type(e)}\n" \
                              f"          message: {str(e)}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
    return message, result


def test_format_controller(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = infogetters.format_controller

    if result:
        # Indata format:
        # (field, formatting, default, expected_result, expected_exception)
        testdata: tuple = (
            (
                (("DaemonSet", "apps"), "coredns-76f75df574-fbjjx"),
                "full",
                ('DaemonSet.apps', 'coredns-76f75df574-fbjjx'),
                None,
            ),
            (
                (("Node", ""), "coredns-76f75df574-fbjjx"),
                "full",
                ("Node", "coredns-76f75df574-fbjjx"),
                None,
            ),
            (
                (("TFJob", "kubeflow.org"), "coredns-76f75df574-fbjjx"),
                "full",
                ("TFJob.kubeflow.org", "coredns-76f75df574-fbjjx"),
                None,
            ),
            (
                (("DaemonSet", "apps"), "coredns-76f75df574-fbjjx"),
                "mixed",
                ("DaemonSet", "coredns-76f75df574-fbjjx"),
                None,
            ),
            (
                (("Node", ""), "coredns-76f75df574-fbjjx"),
                "mixed",
                ("Node", "coredns-76f75df574-fbjjx"),
                None,
            ),
            (
                (("TFJob", "kubeflow.org"), "coredns-76f75df574-fbjjx"),
                "mixed",
                ("TFJob.kubeflow.org", "coredns-76f75df574-fbjjx"),
                None,
            ),
            (
                (("DaemonSet", "apps"), "coredns-76f75df574-fbjjx"),
                "short",
                ("DaemonSet", "coredns-76f75df574-fbjjx"),
                None,
            ),
            (
                (("Node", ""), "coredns-76f75df574-fbjjx"),
                "short",
                ("Node", "coredns-76f75df574-fbjjx"),
                None,
            ),
            (
                (("TFJob", "kubeflow.org"), "coredns-76f75df574-fbjjx"),
                "short",
                ("TFJob", "coredns-76f75df574-fbjjx"),
                None,
            ),
            (
                (("DaemonSet", "apps"), "coredns-76f75df574-fbjjx"),
                "",
                ("", "coredns-76f75df574-fbjjx"),
                None,
            ),
            (
                (("Node", ""), "coredns-76f75df574-fbjjx"),
                "",
                ("", "coredns-76f75df574-fbjjx"),
                None,
            ),
            (
                (("TFJob", "kubeflow.org"), "coredns-76f75df574-fbjjx"),
                "",
                ("", "coredns-76f75df574-fbjjx"),
                None,
            ),
            (
                (("Node", ""), "coredns-76f75df574-fbjjx"),
                "notavalidoption",
                None,
                ValueError,
            ),
        )

        for controller, show_kind, expected_result, expected_exception in testdata:
            try:
                tmp = fun(controller, show_kind)
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"        show_kind: {show_kind}\n" \
                              f"           result: {tmp}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"        show_kind: {show_kind}\n" \
                                  f"        exception: {type(e)}\n" \
                                  f"          message: {str(e)}\n" \
                                  f"         expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"        show_kind: {show_kind}\n" \
                              f"        exception: {type(e)}\n" \
                              f"          message: {str(e)}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
    return message, result


def test_transform_list(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = infogetters.transform_list

    if result:
        # Indata format:
        # (list, transform, expected_result, expected_exception)
        testdata: tuple = (
            (
                [2, 1],
                {
                    "sorted": True,
                    "output": ["key"],
                },
                ["1", "2"],
                None,
            ),
            (
                {2: "", 1: ""},
                {
                    "sorted": True,
                    "output": ["key"],
                },
                ["1", "2"],
                None,
            ),
            (
                ["image1:v2.16", "image2:v2.17"],
                {
                    "key": {
                        "regex": [r"^([^:]+):(.*)"],
                        "groups": [0, 1],
                    },
                    "output": ["key"],
                },
                [("image1", "v2.16"), ("image2", "v2.17")],
                None,
            ),
            (
                ["image1:v2.16", "image2:v2.17"],
                {
                    "key": {
                        "regex": r"^([^:]+):(.*)",
                        "groups": [0, 1],
                    },
                    "output": ["key"],
                },
                [("image1", "v2.16"), ("image2", "v2.17")],
                None,
            ),
            (
                ["image1:v2.16", "image2:v2.17"],
                {
                    "key": {
                        "regex": [r"^([^:]+):(.*)"],
                        "groups": [0, 1],
                        "join": "/",
                    },
                    "output": ["key"],
                },
                [("image1/v2.16"), ("image2/v2.17")],
                None,
            ),
            (
                {"image": "image1:v2.16"},
                {
                    "value": {
                        "regex": [r"^([^:]+):(.*)"],
                        "groups": [0, 1],
                        "join": "/",
                    },
                    "output": ["value"],
                },
                [("image1/v2.16")],
                None,
            ),
            (
                {"image": "image1:v2.16"},
                {
                    "value": {
                        "regex": [r"^([^:]+):(.*)"],
                        "groups": [0],
                    },
                    "output": ["value"],
                },
                [("image1")],
                None,
            ),
            (
                {"image": "image1:v2.16"},
                {
                    "value": {
                        "regex": [r"^([^:]+):(.*)"],
                        "groups": [0, 1],
                        "join": "/",
                    },
                    "output": ["key", "value"],
                },
                [("image", "image1/v2.16")],
                None,
            ),
        )

        for vlist, transform, expected_result, expected_exception in testdata:
            try:
                tmp = fun(vlist, transform)
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"            vlist: {vlist}\n" \
                              f"        transform: {transform}\n" \
                              f"           result: {tmp}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
            except Exception as e:
                raise
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"        exception: {type(e)}\n" \
                                  f"          message: {str(e)}\n" \
                                  f"         expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"        exception: {type(e)}\n" \
                              f"          message: {str(e)}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
    return message, result


def test_get_auth_rule_info(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = infogetters.get_auth_rule_info

    if result:
        # Indata format:
        # (obj, expected_result, expected_exception)
        testdata: tuple = (
            # Normal data.
            (
                # obj
                {
                    "spec": {
                        "rules": [
                            {
                                "from": [
                                    {
                                        "source": {
                                            "requestPrincipals": [
                                                "*@example.com",
                                            ],
                                        },
                                    },
                                ],
                                "to": [
                                    {
                                        "operation": {
                                            "hosts": [
                                                "example.com",
                                                "*.example.com",
                                            ],
                                        },
                                    },
                                ],
                            },
                            {
                                "from": [
                                    {
                                        "source": {
                                            "requestPrincipals": [
                                                "*@another.org",
                                            ],
                                        },
                                    },
                                ],
                                "to": [
                                    {
                                        "operation": {
                                            "hosts": [
                                                ".another.org",
                                                "*.another.org",
                                            ],
                                        },
                                    },
                                ],
                            },
                        ],
                    },
                },
                # expected_result
                [
                    {
                        "sources": [
                            ("", "", "*@example.com", "", "", "", "", ""),
                        ],
                        "operations": [
                            ("example.com,*.example.com", "", "", "", "", "", "", ""),
                        ],
                        "conditions": [],
                    },
                    {
                        "sources": [
                            ("", "", "*@another.org", "", "", "", "", ""),
                        ],
                        "operations": [
                            (".another.org,*.another.org", "", "", "", "", "", "", ""),
                        ],
                        "conditions": [],
                    },
                ],
                # expected_exception
                None,
            ),
            # Conditional.
            (
                # obj
                {
                    "spec": {
                        "rules": [
                            {
                                "from": [
                                    {
                                        "source": {
                                            "principals": [
                                                "cluster.local/ns/default/sa/sleep",
                                            ],
                                        },
                                    },
                                    {
                                        "source": {
                                            "namespaces": [
                                                "test",
                                            ],
                                        },
                                    },
                                ],
                                "to": [
                                    {
                                        "operation": {
                                            "methods": [
                                                "GET",
                                            ],
                                            "paths": [
                                                "/info*",
                                            ],
                                        },
                                    },
                                    {
                                        "operation": {
                                            "methods": [
                                                "POST",
                                            ],
                                            "paths": [
                                                "/data",
                                            ],
                                        },
                                    },
                                ],
                                "when": [
                                    {
                                        "key": "request.auth.claims[iss]",
                                        "values": [
                                            "https://accounts.google.com",
                                        ],
                                    },
                                ],
                            },
                        ],
                    },
                },
                # expected_result
                [
                    {
                        "sources": [
                            ("cluster.local/ns/default/sa/sleep", "", "", "", "", "", "", ""),
                            ("", "", "", "", "test", "", "", ""),
                        ],
                        "operations": [
                            ("", "", "", "", "GET", "", "/info*", ""),
                            ("", "", "", "", "POST", "", "/data", ""),
                        ],
                        "conditions": [
                            ("request.auth.claims[iss]", "https://accounts.google.com",
                             "request.auth.claims[iss]", ""),
                        ],
                    },
                ],
                # expected_exception
                None,
            ),
            # Empty data.
            (
                # obj
                {
                    "spec": {
                        "rules": [
                            {
                                "dummy": None,
                            },
                        ],
                    },
                },
                # expected_result
                [],
                # expected_exception
                None,
            ),
            # No data.
            (
                # obj
                None,
                # expected_result
                [],
                # expected_exception
                None,
            ),
        )

        for obj, expected_result, expected_exception in testdata:
            try:
                tmp = fun(_obj=obj)
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"           result: {tmp}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"        exception: {type(e)}\n" \
                                  f"  expected result: {expected_result}\n" \
                                  f"         expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"        exception: {type(e)}\n" \
                              f"          message: {str(e)}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
    return message, result


def test_get_key_value_info(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = infogetters.get_key_value_info

    if result:
        # Indata format:
        # (obj, expected_result, expected_exception)
        testdata: tuple = (
            (
                {
                    "auth-extra-groups":
                        "c3lzdGVtOmJvb3RzdHJhcHBlcnM6a3ViZWFkbTpkZWZhdWx0LW5vZGUtdG9rZW4=",
                    "token-id": "MzVpbGhv",
                    "empty": "",
                    "too-long": "42".ljust(10000),
                    "base64-utf-8": "QSB0ZXN0IHN0cmluZyB3aXRoIFVURi3ikacK",
                },
                [
                    {
                        "key": "auth-extra-groups",
                        "ref": {
                            "key": "auth-extra-groups",
                            "value": "system:bootstrappers:kubeadm:default-node-token",
                            "decoded_value": "system:bootstrappers:kubeadm:default-node-token",
                            "fully_decoded_value":
                                "system:bootstrappers:kubeadm:default-node-token",
                            "vtype": "string",
                            "vlen": 47
                        },
                        "decoded_value": "system:bootstrappers:kubeadm:default-node-token",
                        "value": "system:bootstrappers:kubeadm:default-node-token",
                        "vtype": "string",
                        "vlen": 47
                    },
                    {
                        "key": "token-id",
                        "ref": {
                            "key": "token-id",
                            "value": "35ilho",
                            "decoded_value": "35ilho",
                            "fully_decoded_value": "35ilho",
                            "vtype": "string",
                            "vlen": 6
                        },
                        "decoded_value": "35ilho",
                        "value": "35ilho",
                        "vtype": "string",
                        "vlen": 6
                    },
                    {
                        "key": "empty",
                        "ref": {
                            "key": "empty",
                            "value": "",
                            "decoded_value": "",
                            "fully_decoded_value": "",
                            "vtype": "empty",
                            "vlen": 0
                        },
                        "decoded_value": "",
                        "value": "",
                        "vtype": "empty",
                        "vlen": 0
                    },
                    {
                        "key": "too-long",
                        "ref": {
                            "key": "too-long",
                            "value": "42".ljust(10000),
                            "decoded_value": "42".ljust(10000)[0:8192 - 1],
                            "fully_decoded_value": "42".ljust(10000),
                            "vtype": "string [truncated]",
                            "vlen": 10000
                        },
                        "decoded_value": "42".ljust(10000)[0:8192 - 1],
                        "value": "42".ljust(10000),
                        "vtype": "string [truncated]",
                        "vlen": 10000
                    },
                    {
                        "key": "base64-utf-8",
                        "ref": {
                            "key": "base64-utf-8",
                            "value": "QSB0ZXN0IHN0cmluZyB3aXRoIFVURi3ikacK",
                            "decoded_value": "QSB0ZXN0IHN0cmluZyB3aXRoIFVURi3ikacK",
                            "fully_decoded_value": "A test string with UTF-⑧\n",
                            "vtype": "base64-utf-8",
                            "vlen": 36
                        },
                        "decoded_value": "QSB0ZXN0IHN0cmluZyB3aXRoIFVURi3ikacK",
                        "value": "QSB0ZXN0IHN0cmluZyB3aXRoIFVURi3ikacK",
                        "vtype": "base64-utf-8",
                        "vlen": 36
                    },
                ],
                None,
            ),
        )

        for obj, expected_result, expected_exception in testdata:
            try:
                tmp = fun(_vlist=obj)
                if len(tmp) != len(expected_result):
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"              len: {len(tmp)}\n" \
                              f"     expected len: {len(expected_result)}"
                    result = False
                    break
                else:
                    for i, item in enumerate(tmp):
                        for key, value in expected_result[i].items():
                            result_value = deep_get(item, DictPath(key))
                            if result_value != value:
                                message = f"{fun.__name__}() did not yield expected result:\n" \
                                          f"           result: {result_value}\n" \
                                          f"         expected: {value}"
                                result = False
                                break
                        if not result:
                            break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"        exception: {type(e)}\n" \
                                  f"          message: {str(e)}\n" \
                                  f"         expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"        exception: {type(e)}\n" \
                              f"          message: {str(e)}\n" \
                              f"         expected: {len(expected_result)}\n" \
                              f"{yaml_dump(expected_result, base_indent=17)}"
                    result = False
                    break
    return message, result


def test_get_limit_info(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = infogetters.get_limit_info

    if result:
        # Indata format:
        # (obj, hard_path, used_path, expected_result, expected_exception)
        testdata: tuple = (
            # Default hard path, default used path.
            (
                # obj
                {
                    "spec": {
                        "limits": [
                            {
                                "type": "Container",
                                "default": {
                                    "memory": "512Mi",
                                },
                                "defaultRequest": {
                                    "memory": "256Mi",
                                },
                            },
                        ],
                    },
                },
                # expected_result
                [
                    {
                        "name": "memory",
                        "ref": {
                            "type": "Container",
                            "default": {
                                "memory": "512Mi",
                            },
                            "defaultRequest": {
                                "memory": "256Mi",
                            },
                        },
                        "ltype": "Container",
                        "lmin": "-",
                        "lmax": "-",
                        "default_request": "256Mi",
                        "default_limit": "512Mi",
                        "max_lr_ratio": "-",
                    },
                ],
                # expected_exception
                None,
            ),
            # Default hard path, default used path.
            (
                # obj
                {
                    "spec": {
                        "limits": [
                            {
                                "type": "Container",
                                "max": {
                                    "cpu": "4",
                                },
                                "maxLimitRequestRatio": {
                                    "cpu": "4",
                                },
                                "min": {
                                    "cpu": "100m",
                                },
                            },
                        ],
                    },
                },
                # expected_result
                [
                    {
                        "name": "cpu",
                        "ref": {
                            "type": "Container",
                            "max": {
                                "cpu": "4",
                            },
                            "maxLimitRequestRatio": {
                                "cpu": "4",
                            },
                            "min": {
                                "cpu": "100m",
                            },
                        },
                        "ltype": "Container",
                        "lmin": "100m",
                        "lmax": "4",
                        "default_request": "-",
                        "default_limit": "-",
                        "max_lr_ratio": "4",
                    },
                ],
                # expected_exception
                None,
            ),
            # obj = None, Default hard path, default used path.
            (
                # obj
                None,
                # expected_result
                [],
                # expected_exception
                None,
            ),
        )

        for obj, expected_result, expected_exception in testdata:
            try:
                tmp = fun(_obj=obj)
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"           result: {tmp}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"           result: {tmp}\n" \
                                  f"  expected result: {expected_result}\n" \
                                  f"         expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"           result: {tmp}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
    return message, result


def test_get_obj_dictlist(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = infogetters.get_obj_dictlist

    if result:
        # Indata format:
        # (obj, path, ipath, values, kwargs, expected_result, expected_exception)
        testdata: tuple = (
            # Single dict entry.
            (
                # obj
                {
                    "spec": {
                        "block": {
                            "10.244.226.192/26": 1,
                        },
                    },
                },
                # path
                ["spec#block"],
                # ipath
                {
                    "transform": {
                        "key": {
                            "regex": [r"^([^/]+)/(.+)"],
                            "groups": [0, 1],
                            "join": ["/"],
                        },
                        "output": ["key"],
                        "sorted": True,
                    },
                },
                # values
                [],
                # kwargs
                {
                    "default": None,
                    "fallback_on_empty": False,
                    "vtype": None,
                },
                [("10.244.226.192/26", None)],
                None,
            ),
            # Multiple dict entries.
            (
                # obj
                {
                    "spec": {
                        "block": {
                            "10.244.226.192/26": 1,
                            "192.168.10.0/26": 1,
                        },
                    },
                },
                # path
                ["spec#block"],
                # ipath
                {
                    "transform": {
                        "key": {
                            "regex": [r"^([^/]+)/(.+)"],
                            "groups": [0, 1],
                            "join": ["/"],
                        },
                        "output": ["key"],
                        "sorted": True,
                    },
                },
                # values
                [],
                # kwargs
                {
                    "default": None,
                    "fallback_on_empty": False,
                    "vtype": None,
                },
                [('10.244.226.192/26', None), ('192.168.10.0/26', None)],
                None,
            ),
            # No data, fallback on empty.
            (
                # obj
                {},
                # path
                ["spec#block"],
                # ipath
                {
                    "transform": {
                        "key": {
                            "regex": [r"^([^/]+)/(.+)"],
                            "groups": [0, 1],
                            "join": ["/"],
                        },
                        "output": ["key"],
                        "sorted": True,
                    },
                },
                # values
                [],
                # kwargs
                {
                    "default": "<none>",
                    "fallback_on_empty": True,
                    "vtype": None,
                },
                [("<none>", None)],
                None,
            ),
        )

        for obj, path, ipath, values, kwargs, expected_result, expected_exception in testdata:
            values_in = copy.deepcopy(values)
            try:
                tmp = fun(obj=obj, path=path, ipath=ipath, values=values, **kwargs)
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"              obj: {obj}\n" \
                              f"             path: {path}\n" \
                              f"            ipath: {ipath}\n" \
                              f"           kwargs: {kwargs}\n" \
                              f"      values (in): {values_in}\n" \
                              f"     values (out): {tmp}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"              obj: {obj}\n" \
                                  f"             path: {path}\n" \
                                  f"            ipath: {ipath}\n" \
                                  f"           kwargs: {kwargs}\n" \
                                  f"      values (in): {values_in}\n" \
                                  f"        exception: {type(e)}\n" \
                                  f"          message: {str(e)}\n" \
                                  f"         expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"              obj: {obj}\n" \
                              f"             path: {path}\n" \
                              f"            ipath: {ipath}\n" \
                              f"           kwargs: {kwargs}\n" \
                              f"      values (in): {values_in}\n" \
                              f"        exception: {type(e)}\n" \
                              f"          message: {str(e)}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
    return message, result


def test_get_obj_items(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = infogetters.get_obj_items

    if result:
        # Indata format:
        # (obj, mpaths, ipath, values, kwargs, expected_result, expected_exception)
        testdata: tuple = (
            # Standard behaviour.
            (
                # obj
                {
                    "metadata": {
                        "ownerReferences": [
                            {
                                "apiVersion": "apps/v1",
                                "kind": "ReplicaSet",
                                "name": "aaq-controller-5d684d9c84",
                                "uid": "42c1f1a2-beaa-4849-8922-c86cff588bc7",
                                "controller": True,
                                "blockOwnerDeletion": True
                            }
                        ],
                    },
                },
                # mpaths
                [["metadata#ownerReferences"]],
                # ipath
                {
                    "when": [
                        {
                            "key": "controller",
                            "eq": True
                        }
                    ],
                },
                # values
                [],
                # kwargs
                {
                    "default": ["<none>"],
                    "fallback_on_empty": False,
                    "subpaths": ["kind", "apiVersion", "name"],
                    "limit": None,
                    "action": "",
                    "pathtype": "items",
                    "vtype": ["kind", "api_group", "name"]
                },
                # expected_result
                [
                    (
                        ("ReplicaSet", "apps/v1", "aaq-controller-5d684d9c84"),
                        ["kind", "api_group", "name"]
                    ),
                ],
                # expected_exception
                None,
            ),
            # action=sum
            # Note: The action does not take place in get_obj_items;
            # it just changes the format of the data being returned).
            (
                # obj
                {
                    "containers": [
                        {
                            "name": "openshift-apiserver",
                            "usage": {
                                "cpu": "48565645n", "memory": "471852Ki"
                            }
                        },
                        {
                            "name": "openshift-apiserver-check-endpoints",
                            "usage": {
                                "cpu": "962452n",
                                "memory": "115652Ki"
                            }
                        }
                    ],
                },
                # mpaths
                [["containers"]],
                # ipath
                {},
                # values
                [],
                # kwargs
                {
                    "default": None,
                    "fallback_on_empty": False,
                    "subpaths": ["usage#cpu"],
                    "limit": None,
                    "action": "sum",
                    "pathtype": "items",
                    "vtype": "cpu_usage"
                },
                # expected_result
                [(["48565645n", "962452n"], "cpu_usage")],
                # expected_exception
                None,
            ),
            # action=sum, no data
            # Note: The action does not take place in get_obj_items;
            # it just changes the format of the data being returned).
            (
                # obj
                {
                    "containers": [],
                },
                # mpaths
                [["containers"]],
                # ipath
                {},
                # values
                [],
                # kwargs
                {
                    "default": None,
                    "fallback_on_empty": False,
                    "subpaths": ["usage#cpu"],
                    "limit": None,
                    "action": "sum",
                    "pathtype": "items",
                    "vtype": "cpu_usage"
                },
                # expected_result
                [],
                # expected_exception
                None,
            ),
            # action=sum, default
            # Note: The action does not take place in get_obj_items;
            # it just changes the format of the data being returned).
            (
                # obj
                {
                    "containers": [],
                },
                # mpaths
                [["containers"]],
                # ipath
                {},
                # values
                [],
                # kwargs
                {
                    "default": ["0n"],
                    "fallback_on_empty": False,
                    "subpaths": ["usage#cpu"],
                    "limit": None,
                    "action": "sum",
                    "pathtype": "items",
                    "vtype": "cpu_usage"
                },
                # expected_result
                [(["0n"], "cpu_usage")],
                # expected_exception
                None,
            ),
            # limit=1
            (
                # obj
                {
                    "containers": [
                        {
                            "name": "openshift-apiserver",
                            "usage": {
                                "cpu": "48565645n", "memory": "471852Ki"
                            }
                        },
                        {
                            "name": "openshift-apiserver-check-endpoints",
                            "usage": {
                                "cpu": "962452n",
                                "memory": "115652Ki"
                            }
                        }
                    ],
                },
                # mpaths
                [["containers"]],
                # ipath
                {},
                # values
                [],
                # kwargs
                {
                    "default": None,
                    "fallback_on_empty": False,
                    "subpaths": ["usage#cpu"],
                    "limit": 1,
                    "action": "",
                    "pathtype": "items",
                    "vtype": "cpu_usage"
                },
                # expected_result
                [("48565645n", "cpu_usage")],
                # expected_exception
                None,
            ),
            # limit=1, prefix, suffix
            (
                # obj
                {
                    "containers": [
                        {
                            "name": "openshift-apiserver",
                            "usage": {
                                "cpu": "48565645n", "memory": "471852Ki"
                            }
                        },
                        {
                            "name": "openshift-apiserver-check-endpoints",
                            "usage": {
                                "cpu": "962452n",
                                "memory": "115652Ki"
                            }
                        }
                    ],
                },
                # mpaths
                [["containers"]],
                # ipath
                {
                    "prefix": "<",
                    "suffix": ">",
                },
                # values
                [],
                # kwargs
                {
                    "default": None,
                    "fallback_on_empty": False,
                    "subpaths": ["usage#cpu"],
                    "limit": 1,
                    "action": "",
                    "pathtype": "items",
                    "vtype": "cpu_usage",
                },
                # expected_result
                [("<48565645n>", "cpu_usage")],
                # expected_exception
                None,
            ),
            # regex
            (
                # obj
                {
                    "containers": [
                        {
                            "name": "openshift-apiserver",
                        },
                    ],
                },
                # mpaths
                [["containers"]],
                # ipath
                {
                    "regex": ".*-(.*)",
                },
                # values
                [],
                # kwargs
                {
                    "default": None,
                    "fallback_on_empty": False,
                    "subpaths": ["name"],
                    "limit": 1,
                    "action": "",
                    "pathtype": "items",
                    "vtype": "cpu_usage",
                },
                # expected_result
                [(["apiserver"], "cpu_usage")],
                # expected_exception
                None,
            ),
        )

        for obj, mpaths, ipath, values, kwargs, expected_result, expected_exception in testdata:
            values_in = copy.deepcopy(values)
            try:
                tmp = fun(obj=obj, mpaths=mpaths, ipath=ipath, values=values, **kwargs)
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"              obj: {obj}\n" \
                              f"           mpaths: {mpaths}\n" \
                              f"            ipath: {ipath}\n" \
                              f"           kwargs: {kwargs}\n" \
                              f"      values (in): {values_in}\n" \
                              f"     values (out): {tmp}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"              obj: {obj}\n" \
                                  f"           mpaths: {mpaths}\n" \
                                  f"            ipath: {ipath}\n" \
                                  f"           kwargs: {kwargs}\n" \
                                  f"      values (in): {values_in}\n" \
                                  f"        exception: {type(e)}\n" \
                                  f"          message: {str(e)}\n" \
                                  f"         expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"              obj: {obj}\n" \
                              f"           mpaths: {mpaths}\n" \
                              f"            ipath: {ipath}\n" \
                              f"           kwargs: {kwargs}\n" \
                              f"      values (in): {values_in}\n" \
                              f"        exception: {type(e)}\n" \
                              f"          message: {str(e)}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
    return message, result


def test_get_obj_key_value(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = infogetters.get_obj_key_value

    if result:
        # Indata format:
        # (obj, path, ipath, values, kwargs, expected_result, expected_exception)
        testdata: tuple = (
            # No transformation of key or value.
            (
                # obj
                {
                    "metadata": {
                        "labels": {
                            "node-role.kubernetes.io/control-plane": "",
                        },
                    },
                },
                # path
                ["metadata#labels"],
                # ipath
                {
                    "subtype": "dict",
                    "key": {
                        "transform": {
                            "node-role.kubernetes.io/master":
                                "node-role.kubernetes.io/control-plane",
                        },
                    },
                    "value": {
                        "transform": {
                            "true": "",
                        },
                    },
                },
                # values
                [],
                # kwargs
                {
                    "default": ["<none>"],
                    "vtype": None,
                },
                [(("node-role.kubernetes.io/control-plane", ""), None)],
                None,
            ),
            # No transformation of key or value; when-filter; not filtered.
            (
                # obj
                {
                    "metadata": {
                        "labels": {
                            "node-role.kubernetes.io/control-plane": "",
                        },
                    },
                },
                # path
                ["metadata#labels"],
                # ipath
                {
                    "subtype": "dict",
                    "key": {
                        "transform": {
                            "node-role.kubernetes.io/master":
                                "node-role.kubernetes.io/control-plane",
                        },
                    },
                    "value": {
                        "transform": {
                            "true": "",
                        },
                    },
                    "when": [
                        {
                            "key_startswith": "node-role.kubernetes.io",
                        },
                    ],
                },
                # values
                [],
                # kwargs
                {
                    "default": ["<none>"],
                    "vtype": None,
                },
                [(("node-role.kubernetes.io/control-plane", ""), None)],
                None,
            ),
            # No transformation of key or value; when-filter; filtered.
            (
                # obj
                {
                    "metadata": {
                        "labels": {
                            "node-role.kubernetes.io/control-plane": "",
                            "foo": "bar",
                        },
                    },
                },
                # path
                ["metadata#labels"],
                # ipath
                {
                    "subtype": "dict",
                    "key": {
                        "transform": {
                            "node-role.kubernetes.io/master":
                                "node-role.kubernetes.io/control-plane",
                        },
                    },
                    "value": {
                        "transform": {
                            "true": "",
                        },
                    },
                    "when": [
                        {
                            "key_startswith": "node-role.kubernetes.io",
                        },
                    ],
                },
                # values
                [],
                # kwargs
                {
                    "default": ["<none>"],
                    "vtype": None,
                },
                [(("node-role.kubernetes.io/control-plane", ""), None)],
                None,
            ),
            # Transformation of key, no transformation of value.
            (
                # obj
                {
                    "metadata": {
                        "labels": {
                            "node-role.kubernetes.io/master": "",
                        },
                    },
                },
                # path
                ["metadata#labels"],
                # ipath
                {
                    "subtype": "dict",
                    "key": {
                        "transform": {
                            "node-role.kubernetes.io/master":
                                "node-role.kubernetes.io/control-plane",
                        },
                    },
                    "value": {
                        "transform": {
                            "true": "",
                        },
                    },
                },
                # values
                [],
                # kwargs
                {
                    "default": ["<none>"],
                    "vtype": None,
                },
                [(("node-role.kubernetes.io/control-plane", ""), None)],
                None,
            ),
            # Transformation of key and value.
            (
                # obj
                {
                    "metadata": {
                        "labels": {
                            "node-role.kubernetes.io/master": "true",
                        },
                    },
                },
                # path
                ["metadata#labels"],
                # ipath
                {
                    "subtype": "dict",
                    "key": {
                        "transform": {
                            "node-role.kubernetes.io/master":
                                "node-role.kubernetes.io/control-plane",
                        },
                    },
                    "value": {
                        "transform": {
                            "true": "",
                        },
                    },
                },
                # values
                [],
                # kwargs
                {
                    "default": ["<none>"],
                    "vtype": None,
                },
                [(("node-role.kubernetes.io/control-plane", ""), None)],
                None,
            ),
            # strlist, no transformations.
            (
                # obj
                {
                    "data": "foo=bar,baz=42",
                },
                # path
                ["data"],
                # ipath
                {
                    "subtype": "strlist",
                },
                # values
                [],
                # kwargs
                {
                    "default": ["<none>"],
                    "vtype": None,
                },
                [(("foo", "bar"), None), (("baz", "42"), None)],
                None,
            ),
            # strlist, not a key=value.
            (
                # obj
                {
                    "data": "foo=bar=42",
                },
                # path
                ["data"],
                # ipath
                {
                    "subtype": "strlist",
                },
                # values
                [],
                # kwargs
                {
                    "default": ["<none>"],
                    "vtype": None,
                },
                [(("foo=bar=42"), None)],
                None,
            ),
        )

        for obj, path, ipath, values, kwargs, expected_result, expected_exception in testdata:
            values_in = copy.deepcopy(values)
            try:
                tmp = fun(obj=obj, path=path, ipath=ipath, values=values, **kwargs)
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"              obj: {obj}\n" \
                              f"             path: {path}\n" \
                              f"            ipath: {ipath}\n" \
                              f"           kwargs: {kwargs}\n" \
                              f"      values (in): {values_in}\n" \
                              f"     values (out): {tmp}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"              obj: {obj}\n" \
                                  f"             path: {path}\n" \
                                  f"            ipath: {ipath}\n" \
                                  f"           kwargs: {kwargs}\n" \
                                  f"      values (in): {values_in}\n" \
                                  f"        exception: {type(e)}\n" \
                                  f"          message: {str(e)}\n" \
                                  f"         expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"              obj: {obj}\n" \
                              f"             path: {path}\n" \
                              f"            ipath: {ipath}\n" \
                              f"           kwargs: {kwargs}\n" \
                              f"      values (in): {values_in}\n" \
                              f"        exception: {type(e)}\n" \
                              f"          message: {str(e)}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
    return message, result


def test_get_obj_list(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = infogetters.get_obj_list

    if result:
        # Indata format:
        # (obj, path, ipath, values, kwargs, expected_result, expected_exception)
        testdata: tuple = (
            # Single list entry.
            (
                # obj
                {
                    "spec": {
                        "clusterIPs": [
                            "10.96.0.10",
                        ],
                        "clusterIP": "10.96.0.10",
                    },
                },
                # path
                ["spec#clusterIPs", "spec#clusterIP"],
                # ipath
                {
                    "sorted": False,
                    "none_str_as_none": True,
                },
                # values
                [],
                # kwargs
                {
                    "default": ["<none>"],
                },
                [(["10.96.0.10"], None)],
                None,
            ),
            # Multiple list entries.
            (
                # obj
                {
                    "spec": {
                        "clusterIPs": [
                            "10.96.0.10",
                            "10.96.0.11",
                        ],
                        "clusterIP": "10.96.0.10",
                    },
                },
                # path
                ["spec#clusterIPs", "spec#clusterIP"],
                # ipath
                {
                    "sorted": False,
                    "none_str_as_none": True,
                },
                # values
                [],
                # kwargs
                {
                    "default": ["<none>"],
                    "limit": None,
                    "vtype": None,
                },
                [(["10.96.0.10", "10.96.0.11"], None)],
                None,
            ),
            # Multiple list entries; limit.
            (
                # obj
                {
                    "spec": {
                        "clusterIPs": [
                            "10.96.0.10",
                            "10.96.0.11",
                        ],
                        "clusterIP": "10.96.0.10",
                    },
                },
                # path
                ["spec#clusterIPs", "spec#clusterIP"],
                # ipath
                {
                    "sorted": False,
                    "none_str_as_none": True,
                },
                # values
                [],
                # kwargs
                {
                    "default": ["<none>"],
                    "limit": 1,
                    "vtype": None,
                },
                [(["10.96.0.10"], None)],
                None,
            ),
            # Multiple list entries; sorted.
            (
                # obj
                {
                    "spec": {
                        "clusterIPs": [
                            "10.96.0.11",
                            "10.96.0.10",
                        ],
                        "clusterIP": "10.96.0.10",
                    },
                },
                # path
                ["spec#clusterIPs", "spec#clusterIP"],
                # ipath
                {
                    "sorted": True,
                    "none_str_as_none": True,
                },
                # values
                [],
                # kwargs
                {
                    "default": ["<none>"],
                    "limit": None,
                    "vtype": None,
                },
                [(["10.96.0.10", "10.96.0.11"], None)],
                None,
            ),
            # No data; default, no fallback on empty.
            (
                # obj
                {
                    "spec": {
                        "clusterIPs": None,
                    },
                },
                # path
                ["spec#clusterIPs", "spec#clusterIP"],
                # ipath
                {
                    "sorted": True,
                    "none_str_as_none": True,
                },
                # values
                [],
                # kwargs
                {
                    "default": ["<none>"],
                    "fallback_on_empty": False,
                    "limit": None,
                    "vtype": None,
                },
                [(["<none>"], None)],
                None,
            ),
            # No data; default, no fallback on empty.
            (
                # obj
                {
                    "spec": {
                        "clusterIPs": [],
                        "clusterIPs2": ["foo"],
                    },
                },
                # path
                ["spec#clusterIPs", "spec#clusterIPs2"],
                # ipath
                {
                    "sorted": True,
                    "none_str_as_none": True,
                },
                # values
                [],
                # kwargs
                {
                    "default": ["<none>"],
                    "fallback_on_empty": True,
                    "limit": None,
                    "vtype": None,
                },
                [(["foo"], None)],
                None,
            ),
            # Data is str representation of None, none_str_as_none
            (
                # obj
                {
                    "spec": {
                        "clusterIPs": ["None"],
                    },
                },
                # path
                ["spec#clusterIPs"],
                # ipath
                {
                    "sorted": True,
                    "none_str_as_none": True,
                },
                # values
                [],
                # kwargs
                {
                    "default": ["<none>"],
                    "fallback_on_empty": True,
                    "limit": None,
                    "vtype": None,
                },
                [(["<none>"], None)],
                None,
            ),
        )

        for obj, path, ipath, values, kwargs, expected_result, expected_exception in testdata:
            values_in = copy.deepcopy(values)
            try:
                tmp = fun(obj=obj, path=path, ipath=ipath, values=values, **kwargs)
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"              obj: {obj}\n" \
                              f"             path: {path}\n" \
                              f"            ipath: {ipath}\n" \
                              f"           kwargs: {kwargs}\n" \
                              f"      values (in): {values_in}\n" \
                              f"     values (out): {tmp}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"              obj: {obj}\n" \
                                  f"             path: {path}\n" \
                                  f"            ipath: {ipath}\n" \
                                  f"           kwargs: {kwargs}\n" \
                                  f"      values (in): {values_in}\n" \
                                  f"        exception: {type(e)}\n" \
                                  f"          message: {str(e)}\n" \
                                  f"         expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"              obj: {obj}\n" \
                              f"             path: {path}\n" \
                              f"            ipath: {ipath}\n" \
                              f"           kwargs: {kwargs}\n" \
                              f"      values (in): {values_in}\n" \
                              f"        exception: {type(e)}\n" \
                              f"          message: {str(e)}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
    return message, result


def test_get_obj_regex(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = infogetters.get_obj_regex

    if result:
        # Indata format:
        # (obj, path, ipath, values, kwargs, expected_result, expected_exception)
        testdata: tuple = (
            # regex; matches found.
            (
                # obj
                {
                    "spec": {
                        "clusterType": "k8s,bgp,kubeadm,kdd",
                    },
                },
                # path
                ["spec#clusterType"],
                # ipath
                {
                    "regex": r".*(bgp)",
                },
                # values
                [],
                # kwargs
                {
                    "default": None,
                },
                [(("bgp",), "raw")],
                None,
            ),
            # regex; no matches found.
            (
                # obj
                {
                    "spec": {
                        "clusterType": "k8s,bgp,kubeadm,kdd",
                    },
                },
                # path
                ["spec#clusterType"],
                # ipath
                {
                    "regex": r"(bgp)",
                },
                # values
                [],
                # kwargs
                {
                    "default": None,
                },
                [((), "raw")],
                None,
            ),
            # findall; matches found.
            (
                # obj
                {
                    "spec": {
                        "clusterType": "k8s,bgp,kubeadm,kdd",
                    },
                },
                # path
                ["spec#clusterType"],
                # ipath
                {
                    "findall": r"([^,]+)",
                },
                # values
                [],
                # kwargs
                {
                    "default": None,
                },
                [(("k8s", "bgp", "kubeadm", "kdd"), "raw")],
                None,
            ),
            # findall; no matches found.
            (
                # obj
                {
                    "spec": {
                        "clusterType": "k8s,bgp,kubeadm,kdd",
                    },
                },
                # path
                ["spec#clusterType"],
                # ipath
                {
                    "findall": r"(foobar+)",
                },
                # values
                [],
                # kwargs
                {
                    "default": None,
                },
                [((), "raw")],
                None,
            ),
            # findall; no indata, no default.
            (
                # obj
                {},
                # path
                ["spec#clusterType"],
                # ipath
                {
                    "findall": r"(foobar+)",
                },
                # values
                [],
                # kwargs
                {
                    "default": None,
                },
                [((), "raw")],
                None,
            ),
            # findall; no indata, default.
            (
                # obj
                {},
                # path
                ["spec#clusterType"],
                # ipath
                {
                    "findall": r"(foobar+)",
                },
                # values
                [],
                # kwargs
                {
                    "default": ("foobar",),
                },
                [(("foobar",), "raw")],
                None,
            ),
        )

        for obj, path, ipath, values, kwargs, expected_result, expected_exception in testdata:
            values_in = copy.deepcopy(values)
            try:
                tmp = fun(obj=obj, path=path, ipath=ipath, values=values, **kwargs)
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"              obj: {obj}\n" \
                              f"             path: {path}\n" \
                              f"            ipath: {ipath}\n" \
                              f"           kwargs: {kwargs}\n" \
                              f"      values (in): {values_in}\n" \
                              f"     values (out): {tmp}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"              obj: {obj}\n" \
                                  f"             path: {path}\n" \
                                  f"            ipath: {ipath}\n" \
                                  f"           kwargs: {kwargs}\n" \
                                  f"      values (in): {values_in}\n" \
                                  f"        exception: {type(e)}\n" \
                                  f"          message: {str(e)}\n" \
                                  f"         expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"              obj: {obj}\n" \
                              f"             path: {path}\n" \
                              f"            ipath: {ipath}\n" \
                              f"           kwargs: {kwargs}\n" \
                              f"      values (in): {values_in}\n" \
                              f"        exception: {type(e)}\n" \
                              f"          message: {str(e)}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
    return message, result


def test_get_obj_remap(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = infogetters.get_obj_remap

    if result:
        # Indata format:
        # (obj, path, ipath, values, kwargs, expected_result, expected_exception)
        testdata: tuple = (
            # No matches; no default.
            (
                # obj
                {
                    "checks": [
                        {
                            "id": "AVD-KCV-0048"
                        }
                    ],
                    "commands": [
                        {
                            "id": "CMD-0001"
                        }
                    ],
                    "description": "Ensure that the API server pod specification file "
                                   "has permissions of 600 or more restrictive",
                    "id": "1.1.1",
                    "name": "Ensure that the API server pod specification file "
                            "permissions are set to 600 or more restrictive",
                    "severity": "HIGH",
                    "__type": "Basic",
                    "totalFail": 0
                },
                # path
                ["severity"],
                # ipath
                {
                    "path": "severity",
                    "pathtype": "remap",
                    "substitutions": {
                        "CRITICAL": "Critical",
                        "HIGH": "High",
                        "LOW": "Low",
                        "MEDIUM": "Medium",
                        "UNKNOWN": "Unknown"
                    },
                    "when": [
                        {
                            "key": "totalFail",
                            "gt": 0
                        }
                    ]
                },
                # values
                [],
                # kwargs
                {
                    "default": None,
                    "vtype": "raw"
                },
                ([([], "raw")], True),
                None,
            ),
            # No matches; default set.
            (
                # obj
                {
                    "checks": [
                        {
                            "id": "AVD-KCV-0048"
                        }
                    ],
                    "commands": [
                        {
                            "id": "CMD-0001"
                        }
                    ],
                    "description": "Ensure that the API server pod specification file "
                                   "has permissions of 600 or more restrictive",
                    "id": "1.1.1",
                    "name": "Ensure that the API server pod specification file "
                            "permissions are set to 600 or more restrictive",
                    "severity": "HIGH",
                    "__type": "Basic",
                    "totalFail": 0
                },
                # path
                ["severity"],
                # ipath
                {
                    "path": "severity",
                    "pathtype": "remap",
                    "substitutions": {
                        "CRITICAL": "Critical",
                        "HIGH": "High",
                        "LOW": "Low",
                        "MEDIUM": "Medium",
                        "UNKNOWN": "Unknown"
                    },
                    "when": [
                        {
                            "key": "totalFail",
                            "gt": 0
                        }
                    ],
                },
                # values
                [],
                # kwargs
                {
                    "default": "Unaffected",
                    "vtype": "raw"
                },
                # expected result
                ([(["Unaffected"], "raw")], True),
                # expected exception
                None,
            ),
            # At least one match.
            (
                # obj
                {
                    "checks": [
                        {
                            "id": "AVD-KCV-0048"
                        }
                    ],
                    "commands": [
                        {
                            "id": "CMD-0001"
                        }
                    ],
                    "description": "Ensure that the API server pod specification file "
                                   "has permissions of 600 or more restrictive",
                    "id": "1.1.1",
                    "name": "Ensure that the API server pod specification file "
                            "permissions are set to 600 or more restrictive",
                    "severity": "HIGH",
                    "__type": "Basic",
                    "totalFail": 1
                },
                # path
                ["severity"],
                # ipath
                {
                    "path": "severity",
                    "pathtype": "remap",
                    "substitutions": {
                        "CRITICAL": "Critical",
                        "HIGH": "High",
                        "LOW": "Low",
                        "MEDIUM": "Medium",
                        "UNKNOWN": "Unknown"
                    },
                    "when": [
                        {
                            "key": "totalFail",
                            "gt": 0
                        }
                    ]
                },
                # values
                [],
                # kwargs
                {
                    "default": None,
                    "vtype": "raw"
                },
                # expected result
                ([("High", "raw")], True),
                # expected exception
                None,
            ),
            # No when-filter.
            (
                # obj
                {
                    "checks": [
                        {
                            "id": "AVD-KCV-0048"
                        }
                    ],
                    "commands": [
                        {
                            "id": "CMD-0001"
                        }
                    ],
                    "description": "Ensure that the API server pod specification file "
                                   "has permissions of 600 or more restrictive",
                    "id": "1.1.1",
                    "name": "Ensure that the API server pod specification file "
                            "permissions are set to 600 or more restrictive",
                    "severity": "HIGH",
                    "__type": "Basic",
                    "totalFail": 1
                },
                # path
                ["severity"],
                # ipath
                {
                    "path": "severity",
                    "pathtype": "remap",
                    "substitutions": {
                        "CRITICAL": "Critical",
                        "HIGH": "High",
                        "LOW": "Low",
                        "MEDIUM": "Medium",
                        "UNKNOWN": "Unknown"
                    },
                },
                # values
                [],
                # kwargs
                {
                    "default": None,
                    "vtype": "raw"
                },
                # expected result
                ([("High", "raw")], True),
                # expected exception
                None,
            ),
            # No match, default, no when-filter.
            (
                # obj
                {
                    "checks": [
                        {
                            "id": "AVD-KCV-0048"
                        }
                    ],
                    "commands": [
                        {
                            "id": "CMD-0001"
                        }
                    ],
                    "description": "Ensure that the API server pod specification file "
                                   "has permissions of 600 or more restrictive",
                    "id": "1.1.1",
                    "name": "Ensure that the API server pod specification file "
                            "permissions are set to 600 or more restrictive",
                    "severity": "HIGH",
                    "__type": "Basic",
                    "totalFail": 1
                },
                # path
                ["severity"],
                # ipath
                {
                    "path": "severity",
                    "pathtype": "remap",
                    "substitutions": {
                        "CRITICAL": "Critical",
                        "LOW": "Low",
                        "MEDIUM": "Medium",
                        "UNKNOWN": "Unknown",
                        "__default": "Unknown",
                    },
                },
                # values
                [],
                # kwargs
                {
                    "vtype": "raw"
                },
                # expected result
                ([("Unknown", "raw")], True),
                # expected exception
                None,
            ),
            # No match, no default, no when-filter.
            (
                # obj
                {
                    "checks": [
                        {
                            "id": "AVD-KCV-0048"
                        }
                    ],
                    "commands": [
                        {
                            "id": "CMD-0001"
                        }
                    ],
                    "description": "Ensure that the API server pod specification file "
                                   "has permissions of 600 or more restrictive",
                    "id": "1.1.1",
                    "name": "Ensure that the API server pod specification file "
                            "permissions are set to 600 or more restrictive",
                    "severity": "HIGH",
                    "__type": "Basic",
                    "totalFail": 1
                },
                # path
                ["severity"],
                # ipath
                {
                    "path": "severity",
                    "pathtype": "remap",
                    "substitutions": {
                        "CRITICAL": "Critical",
                        "LOW": "Low",
                        "MEDIUM": "Medium",
                        "UNKNOWN": "Unknown",
                    },
                },
                # values
                [],
                # kwargs
                {
                    "vtype": "raw"
                },
                # expected result
                ([("HIGH", "raw")], True),
                # expected exception
                None,
            ),
            # Empty list, no default, no when-filter.
            (
                # obj
                {
                    "checks": [
                        {
                            "id": "AVD-KCV-0048"
                        }
                    ],
                    "commands": [
                        {
                            "id": "CMD-0001"
                        }
                    ],
                    "description": "Ensure that the API server pod specification file "
                                   "has permissions of 600 or more restrictive",
                    "id": "1.1.1",
                    "name": "Ensure that the API server pod specification file "
                            "permissions are set to 600 or more restrictive",
                    "severity": "HIGH",
                    "__type": "Basic",
                    "totalFail": 1
                },
                # path
                ["foo"],
                # ipath
                {
                    "path": "foo",
                    "pathtype": "remap",
                    "substitutions": {
                        "CRITICAL": "Critical",
                        "LOW": "Low",
                        "MEDIUM": "Medium",
                        "UNKNOWN": "Unknown",
                    },
                },
                # values
                [],
                # kwargs
                {
                    "vtype": "raw"
                },
                # expected result
                ([], False),
                # expected exception
                None,
            ),
            # Empty list, default, no when-filter.
            (
                # obj
                {
                    "checks": [
                        {
                            "id": "AVD-KCV-0048"
                        }
                    ],
                    "commands": [
                        {
                            "id": "CMD-0001"
                        }
                    ],
                    "description": "Ensure that the API server pod specification file "
                                   "has permissions of 600 or more restrictive",
                    "id": "1.1.1",
                    "name": "Ensure that the API server pod specification file "
                            "permissions are set to 600 or more restrictive",
                    "severity": "HIGH",
                    "__type": "Basic",
                    "totalFail": 1
                },
                # path
                ["foo"],
                # ipath
                {
                    "path": "foo",
                    "pathtype": "remap",
                    "substitutions": {
                        "CRITICAL": "Critical",
                        "LOW": "Low",
                        "MEDIUM": "Medium",
                        "UNKNOWN": "Unknown",
                    },
                },
                # values
                [],
                # kwargs
                {
                    "default": "HIGH",
                    "vtype": "raw"
                },
                # expected result
                ([("HIGH", "raw")], True),
                # expected exception
                None,
            ),
            # Unmappable data.
            (
                # obj
                {
                    "checks": {},
                },
                # path
                ["checks"],
                # ipath
                {
                    "path": "checks",
                    "pathtype": "remap",
                    "substitutions": {
                        "CRITICAL": "Critical",
                        "HIGH": "High",
                        "LOW": "Low",
                        "MEDIUM": "Medium",
                        "UNKNOWN": "Unknown"
                    },
                },
                # values
                [],
                # kwargs
                {
                    "default": None,
                    "vtype": "raw"
                },
                # expected result
                None,
                # expected exception
                TypeError,
            ),
        )

        for obj, path, ipath, values, kwargs, expected_result, expected_exception in testdata:
            values_in = copy.deepcopy(values)
            try:
                tmp = fun(obj=obj, path=path, ipath=ipath, values=values, **kwargs)
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"              obj: {obj}\n" \
                              f"             path: {path}\n" \
                              f"            ipath: {ipath}\n" \
                              f"           kwargs: {kwargs}\n" \
                              f"      values (in): {values_in}\n" \
                              f"     values (out): {tmp}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"              obj: {obj}\n" \
                                  f"             path: {path}\n" \
                                  f"            ipath: {ipath}\n" \
                                  f"           kwargs: {kwargs}\n" \
                                  f"      values (in): {values_in}\n" \
                                  f"        exception: {type(e)}\n" \
                                  f"          message: {str(e)}\n" \
                                  f"         expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"              obj: {obj}\n" \
                              f"             path: {path}\n" \
                              f"            ipath: {ipath}\n" \
                              f"           kwargs: {kwargs}\n" \
                              f"      values (in): {values_in}\n" \
                              f"        exception: {type(e)}\n" \
                              f"          message: {str(e)}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
    return message, result


def test_get_promrules_info(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = infogetters.get_promrules_info

    if result:
        # Indata format:
        # (obj, expected_result, expected_exception)
        testdata: tuple = (
            (
                {
                    "spec": {
                        "groups": [
                            {
                                "name": "GrafanaAlerts",
                                "rules": [
                                    {
                                        "alert": "GrafanaRequestsFailing",
                                        "annotations": {
                                            "message":
                                                "{{ $labels.namespace }}/{{ $labels.job }}/"
                                                "{{ $labels.handler }} is experiencing "
                                                "{{ $value | humanize }}% errors",
                                            "runbook_url":
                                                "https://runbooks.prometheus-operator.dev/"
                                                "runbooks/grafana/grafanarequestsfailing"
                                        },
                                        "expr":
                                            "100 * sum without (status_code) "
                                            "(namespace_job_handler_statuscode:"
                                            "grafana_http_request_duration_seconds_count:"
                                            "rate5m{handler!~\"/api/datasources/proxy/:id.*|"
                                            "/api/ds/query|/api/tsdb/query\", "
                                            "status_code=~\"5..\"})\n/\nsum without (status_code) "
                                            "(namespace_job_handler_statuscode:"
                                            "grafana_http_request_duration_seconds_count:"
                                            "rate5m{handler!~\"/api/datasources/proxy/:"
                                            "id.*|/api/ds/query|/api/tsdb/query\"})\n\u003e 50\n",
                                        "for": "5m",
                                        "labels": {
                                            "severity": "warning"
                                        }
                                    }
                                ]
                            },
                            {
                                "name": "grafana_rules",
                                "rules": [
                                    {
                                        "expr":
                                            "sum by (namespace, job, handler, status_code) "
                                            "(rate("
                                            "grafana_http_request_duration_seconds_count[5m]))\n",
                                        "record":
                                            "namespace_job_handler_statuscode:"
                                            "grafana_http_request_duration_seconds_count:rate5m"
                                    }
                                ]
                            }
                        ]
                    }
                },
                [
                    {
                        "group": "GrafanaAlerts",
                        "ref": {
                            "alert": "GrafanaRequestsFailing",
                            "annotations": {
                                "message":
                                    "{{ $labels.namespace }}/{{ $labels.job }}/"
                                    "{{ $labels.handler }} is experiencing "
                                    "{{ $value | humanize }}% errors",
                                "runbook_url":
                                    "https://runbooks.prometheus-operator.dev/runbooks/"
                                    "grafana/grafanarequestsfailing"
                            },
                            "expr":
                                "100 * sum without (status_code) "
                                "(namespace_job_handler_statuscode:"
                                "grafana_http_request_duration_seconds_count:"
                                "rate5m{handler!~\"/api/datasources/proxy/:"
                                "id.*|/api/ds/query|/api/tsdb/query\", "
                                "status_code=~\"5..\"})\n/\nsum without (status_code) "
                                "(namespace_job_handler_statuscode:"
                                "grafana_http_request_duration_seconds_count:"
                                "rate5m{handler!~\"/api/datasources/proxy/:"
                                "id.*|/api/ds/query|/api/tsdb/query\"})\n> 50\n",
                            "for": "5m",
                            "labels": {
                                "severity": "warning"
                            },
                            "_extra_data": {
                                "name": "GrafanaRequestsFailing",
                                "group": "GrafanaAlerts",
                                "rtype": "Alert"
                            }
                        },
                        "rtype": "Alert",
                        "alertrecord": "GrafanaRequestsFailing",
                        "duration": 300
                    },
                    {
                        "group": "grafana_rules",
                        "ref": {
                            "expr":
                                "sum by (namespace, job, handler, status_code) "
                                "(rate(grafana_http_request_duration_seconds_count[5m]))\n",
                            "record":
                                "namespace_job_handler_statuscode:"
                                "grafana_http_request_duration_seconds_count:rate5m",
                            "_extra_data": {
                                "name":
                                    "namespace_job_handler_statuscode:"
                                    "grafana_http_request_duration_seconds_count:rate5m",
                                "group": "grafana_rules",
                                "rtype": "Record"
                            }
                        },
                        "rtype": "Record",
                        "alertrecord":
                            "namespace_job_handler_statuscode:"
                            "grafana_http_request_duration_seconds_count:rate5m",
                        "duration": -1
                    }
                ],
                None,
            ),
            (
                None,
                [],
                None,
            ),
            (
                {
                    "spec": {
                        "groups": [
                            {
                                "name": "GrafanaAlerts",
                                "rules": [
                                    {
                                        "alert": "GrafanaRequestsFailing",
                                        "record":
                                            "namespace_job_handler_statuscode:"
                                            "grafana_http_request_duration_seconds_count:rate5m"
                                    }
                                ]
                            }
                        ]
                    }
                },
                [],
                None,
            ),
            (
                {
                    "spec": {
                        "groups": [
                            {
                                "name": "GrafanaAlerts",
                                "rules": [
                                    {}
                                ]
                            }
                        ]
                    }
                },
                [],
                None,
            ),
        )

        for obj, expected_result, expected_exception in testdata:
            try:
                tmp = fun(_obj=obj)
                if len(tmp) != len(expected_result):
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"              len: {len(tmp)}\n" \
                              f"     expected len: {len(expected_result)}"
                    result = False
                    break
                else:
                    for i, item in enumerate(tmp):
                        for key, value in expected_result[i].items():
                            result_value = deep_get(item, DictPath(key))
                            if result_value != value:
                                message = f"{fun.__name__}() did not yield expected result:\n" \
                                          f"           result: {result_value}\n" \
                                          f"         expected: {value}"
                                result = False
                                break
                        if not result:
                            break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"        exception: {type(e)}\n" \
                                  f"          message: {str(e)}\n" \
                                  f"         expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"        exception: {type(e)}\n" \
                              f"          message: {str(e)}\n" \
                              f"         expected: {len(expected_result)}\n" \
                              f"{yaml_dump(expected_result, base_indent=17)}"
                    result = False
                    break
    return message, result


def test_get_rq_item_info(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = infogetters.get_rq_item_info

    if result:
        # Indata format:
        # (obj, hard_path, used_path, expected_result, expected_exception)
        testdata: tuple = (
            # Default hard path, default used path.
            (
                # obj
                {
                    "spec": {
                        "hard": {
                            "cpu": "1k",
                            "memory": "200Gi",
                            "pods": "10",
                        },
                    },
                    "status": {
                        "used": {
                            "cpu": "0",
                            "memory": "0",
                            "pods": "0",
                        },
                    },
                },
                # hard_path
                None,
                # used_path
                None,
                # expected_result
                [
                    {
                        "resource": "cpu",
                        "used": 0,
                        "hard": "1k"
                    },
                    {
                        "resource": "memory",
                        "used": 0,
                        "hard": "200Gi"
                    },
                    {
                        "resource": "pods",
                        "used": 0,
                        "hard": "10"
                    }
                ],
                # expected_exception
                None,
            ),
            # obj = None, Default hard path, default used path.
            (
                # obj
                None,
                # hard_path
                None,
                # used_path
                None,
                # expected_result
                [],
                # expected_exception
                None,
            ),
        )

        for obj, hard_path, used_path, expected_result, expected_exception in testdata:
            try:
                tmp = fun(_obj=obj, hard_path=hard_path, used_path=used_path)
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"        hard_path: {hard_path}\n" \
                              f"        used_path: {used_path}\n" \
                              f"           result: {tmp}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"        hard_path: {hard_path}\n" \
                                  f"        used_path: {used_path}\n" \
                                  f"           result: {tmp}\n" \
                                  f"  expected result: {expected_result}\n" \
                                  f"         expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"        hard_path: {hard_path}\n" \
                              f"        used_path: {used_path}\n" \
                              f"           result: {tmp}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
    return message, result


def test_get_subsets_info(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = infogetters.get_subsets_info

    if result:
        test_obj = {
            "subsets": [
                {
                    "addresses": [
                        {
                            "ip": "10.32.0.25",
                            "nodeName": "spr-3",
                            "targetRef": {
                                "kind": "Pod",
                                "name": "coredns-5dd5756b68-7msdj",
                                "namespace": "kube-system",
                                "uid": "cb4b198f-9952-4eec-bfd4-f14cee2333de"
                            }
                        },
                        {
                            "ip": "10.32.0.26",
                            "nodeName": "spr-3",
                            "targetRef": {
                                "kind": "Pod",
                                "name": "coredns-5dd5756b68-2hrl5",
                                "namespace": "kube-system",
                                "uid": "0a1b86f4-6b04-40bb-ab9c-71f6b1c7b395"
                            }
                        }
                    ],
                    "notReadyAddresses": [
                        {
                            "ip": "10.32.0.27",
                            "nodeName": "spr-3",
                            "targetRef": {
                                "kind": "Pod",
                                "name": "coredns-5dd5756b68-7adfs",
                                "namespace": "kube-system",
                                "uid": "cb4b198f-9952-4eec-bfd4-f1abce34fdde"
                            }
                        },
                    ],
                    "ports": [
                        {
                            "name": "dns-tcp",
                            "port": 53,
                            "protocol": "TCP"
                        },
                        {
                            "name": "dns",
                            "port": 53,
                            "protocol": "UDP"
                        },
                        {
                            "name": "metrics",
                            "port": 9153,
                            "protocol": "TCP"
                        },
                    ],
                },
            ],
        }

        # Indata format:
        # (obj, expand_subsets, expected_result, expected_exception)
        testdata: tuple = (
            (
                test_obj,
                "None",
                [
                    {
                        "addresses": ["10.32.0.25", "10.32.0.26"],
                        "ports": [
                            ("dns-tcp", 53, "TCP"),
                            ("dns", 53, "UDP"),
                            ("metrics", 9153, "TCP"),
                        ],
                        "status": "Ready",
                        "status_group": StatusGroup.OK,
                    },
                    {
                        "addresses": ["10.32.0.27"],
                        "ports": [
                            ("dns-tcp", 53, "TCP"),
                            ("dns", 53, "UDP"),
                            ("metrics", 9153, "TCP"),
                        ],
                        "status": "Not Ready",
                        "status_group": StatusGroup.NOT_OK,
                    },
                ],
                None,
            ),
            (
                test_obj,
                "Port",
                [
                    {
                        "addresses": ["10.32.0.25", "10.32.0.26"],
                        "ports": [
                            ("dns-tcp", 53, "TCP"),
                        ],
                        "status": "Ready",
                        "status_group": StatusGroup.OK,
                    },
                    {
                        "addresses": ["10.32.0.27"],
                        "ports": [
                            ("dns-tcp", 53, "TCP"),
                        ],
                        "status": "Not Ready",
                        "status_group": StatusGroup.NOT_OK,
                    },
                    {
                        "addresses": ["10.32.0.25", "10.32.0.26"],
                        "ports": [
                            ("dns", 53, "UDP"),
                        ],
                        "status": "Ready",
                        "status_group": StatusGroup.OK,
                    },
                    {
                        "addresses": ["10.32.0.27"],
                        "ports": [
                            ("dns", 53, "UDP"),
                        ],
                        "status": "Not Ready",
                        "status_group": StatusGroup.NOT_OK,
                    },
                    {
                        "addresses": ["10.32.0.25", "10.32.0.26"],
                        "ports": [
                            ("metrics", 9153, "TCP"),
                        ],
                        "status": "Ready",
                        "status_group": StatusGroup.OK,
                    },
                    {
                        "addresses": ["10.32.0.27"],
                        "ports": [
                            ("metrics", 9153, "TCP"),
                        ],
                        "status": "Ready",
                        "status_group": StatusGroup.NOT_OK,
                    },
                ],
                None,
            ),
            (
                test_obj,
                "Address",
                [
                    {
                        "addresses": ["10.32.0.25"],
                        "ports": [
                            ("dns-tcp", 53, "TCP"),
                            ("dns", 53, "UDP"),
                            ("metrics", 9153, "TCP"),
                        ],
                        "status": "Ready",
                        "status_group": StatusGroup.OK,
                    },
                    {
                        "addresses": ["10.32.0.26"],
                        "ports": [
                            ("dns-tcp", 53, "TCP"),
                            ("dns", 53, "UDP"),
                            ("metrics", 9153, "TCP"),
                        ],
                        "status": "Ready",
                        "status_group": StatusGroup.OK,
                    },
                    {
                        "addresses": ["10.32.0.27"],
                        "ports": [
                            ("dns-tcp", 53, "TCP"),
                            ("dns", 53, "UDP"),
                            ("metrics", 9153, "TCP"),
                        ],
                        "status": "Not Ready",
                        "status_group": StatusGroup.NOT_OK,
                    },
                ],
                None,
            ),
            (
                test_obj,
                "Both",
                [
                    {
                        "addresses": ["10.32.0.25"],
                        "ports": [
                            ("dns-tcp", 53, "TCP"),
                        ],
                        "status": "Ready",
                        "status_group": StatusGroup.OK,
                    },
                    {
                        "addresses": ["10.32.0.26"],
                        "ports": [
                            ("dns-tcp", 53, "TCP"),
                        ],
                        "status": "Ready",
                        "status_group": StatusGroup.OK,
                    },
                    {
                        "addresses": ["10.32.0.27"],
                        "ports": [
                            ("dns-tcp", 53, "TCP"),
                        ],
                        "status": "Not Ready",
                        "status_group": StatusGroup.NOT_OK,
                    },
                    {
                        "addresses": ["10.32.0.25"],
                        "ports": [
                            ("dns", 53, "UDP"),
                        ],
                        "status": "Ready",
                        "status_group": StatusGroup.OK,
                    },
                    {
                        "addresses": ["10.32.0.26"],
                        "ports": [
                            ("dns", 53, "UDP"),
                        ],
                        "status": "Ready",
                        "status_group": StatusGroup.OK,
                    },
                    {
                        "addresses": ["10.32.0.27"],
                        "ports": [
                            ("dns", 53, "UDP"),
                        ],
                        "status": "Not Ready",
                        "status_group": StatusGroup.NOT_OK,
                    },
                    {
                        "addresses": ["10.32.0.25"],
                        "ports": [
                            ("metrics", 9153, "TCP"),
                        ],
                        "status": "Ready",
                        "status_group": StatusGroup.OK,
                    },
                    {
                        "addresses": ["10.32.0.26"],
                        "ports": [
                            ("metrics", 9153, "TCP"),
                        ],
                        "status": "Ready",
                        "status_group": StatusGroup.OK,
                    },
                    {
                        "addresses": ["10.32.0.27"],
                        "ports": [
                            ("metrics", 9153, "TCP"),
                        ],
                        "status": "Ready",
                        "status_group": StatusGroup.NOT_OK,
                    },
                ],
                None,
            ),
            (
                {
                    "subsets": [
                        {
                            "addresses": [
                                {
                                    "ip": "10.32.0.25",
                                    "nodeName": "spr-3",
                                    "targetRef": {
                                        "kind": "Pod",
                                        "name": "coredns-5dd5756b68-7msdj",
                                        "namespace": "kube-system",
                                        "uid": "cb4b198f-9952-4eec-bfd4-f14cee2333de"
                                    }
                                },
                            ],
                            "notReadyAddresses": [],
                            "ports": [
                                {
                                    "name": "dns-tcp",
                                    "port": 53,
                                    "protocol": "TCP"
                                },
                                {
                                    "name": "dns",
                                    "port": 53,
                                    "protocol": "UDP"
                                },
                                {
                                    "name": "metrics",
                                    "port": 9153,
                                    "protocol": "TCP"
                                },
                            ],
                        },
                    ],
                },
                "None",
                [
                    {
                        "addresses": ["10.32.0.25"],
                        "ports": [
                            ("dns-tcp", 53, "TCP"),
                            ("dns", 53, "UDP"),
                            ("metrics", 9153, "TCP"),
                        ],
                        "status": "Ready",
                        "status_group": StatusGroup.OK,
                    },
                ],
                None,
            ),
            (
                {
                    "subsets": [
                        {
                            "addresses": [],
                            "notReadyAddresses": [
                                {
                                    "ip": "10.32.0.27",
                                    "nodeName": "spr-3",
                                    "targetRef": {
                                        "kind": "Pod",
                                        "name": "coredns-5dd5756b68-7adfs",
                                        "namespace": "kube-system",
                                        "uid": "cb4b198f-9952-4eec-bfd4-f1abce34fdde"
                                    }
                                },
                            ],
                            "ports": [
                                {
                                    "name": "dns-tcp",
                                    "port": 53,
                                    "protocol": "TCP"
                                },
                                {
                                    "name": "dns",
                                    "port": 53,
                                    "protocol": "UDP"
                                },
                                {
                                    "name": "metrics",
                                    "port": 9153,
                                    "protocol": "TCP"
                                },
                            ],
                        },
                    ],
                },
                "None",
                [
                    {
                        "addresses": ["10.32.0.27"],
                        "ports": [
                            ("dns-tcp", 53, "TCP"),
                            ("dns", 53, "UDP"),
                            ("metrics", 9153, "TCP"),
                        ],
                        "status": "Not Ready",
                        "status_group": StatusGroup.NOT_OK,
                    },
                ],
                None,
            ),
            (
                {
                    "subsets": [
                        {
                            "addresses": [],
                            "notReadyAddresses": [],
                            "ports": [
                                {
                                    "name": "dns-tcp",
                                    "port": 53,
                                    "protocol": "TCP"
                                },
                                {
                                    "name": "dns",
                                    "port": 53,
                                    "protocol": "UDP"
                                },
                                {
                                    "name": "metrics",
                                    "port": 9153,
                                    "protocol": "TCP"
                                },
                            ],
                        },
                    ],
                },
                "None",
                [],
                None,
            ),
            (
                {
                    "subsets": [
                        {
                            "addresses": [],
                            "notReadyAddresses": [
                                {
                                    "ip": "10.32.0.27",
                                    "nodeName": "spr-3",
                                    "targetRef": {
                                        "kind": "Pod",
                                        "name": "coredns-5dd5756b68-7adfs",
                                        "namespace": "kube-system",
                                        "uid": "cb4b198f-9952-4eec-bfd4-f1abce34fdde"
                                    }
                                },
                            ],
                            "ports": [],
                        },
                    ],
                },
                "None",
                [
                    {
                        "addresses": ["10.32.0.27"],
                        "ports": [],
                        "status": "Not Ready",
                        "status_group": StatusGroup.NOT_OK,
                    },
                ],
                None,
            ),
            (
                {
                    "subsets": [
                        {
                            "addresses": [],
                            "notReadyAddresses": [
                                {
                                    "ip": "10.32.0.27",
                                    "nodeName": "spr-3",
                                    "targetRef": {
                                        "kind": "Pod",
                                        "name": "coredns-5dd5756b68-7adfs",
                                        "namespace": "kube-system",
                                        "uid": "cb4b198f-9952-4eec-bfd4-f1abce34fdde"
                                    }
                                },
                            ],
                        },
                    ],
                },
                "None",
                [],
                None,
            ),
            (
                {
                    "subsets": [
                        {
                            "addresses": [
                                {
                                    "ip": "10.32.0.25",
                                    "nodeName": "spr-3",
                                    "targetRef": {
                                        "kind": "Pod",
                                        "name": "coredns-5dd5756b68-7msdj",
                                        "namespace": "kube-system",
                                        "uid": "cb4b198f-9952-4eec-bfd4-f14cee2333de"
                                    }
                                },
                            ],
                            "notReadyAddresses": [],
                            "ports": [
                                {
                                    "name": "dns-tcp",
                                    "port": 53,
                                    "protocol": "TCP"
                                },
                            ],
                        },
                    ],
                },
                "Port",
                [
                    {
                        "addresses": ["10.32.0.25"],
                        "ports": [
                            ("dns-tcp", 53, "TCP"),
                        ],
                        "status": "Ready",
                        "status_group": StatusGroup.OK,
                    },
                ],
                None,
            ),
            (
                {
                    "subsets": [
                        {
                            "addresses": [],
                            "notReadyAddresses": [
                                {
                                    "ip": "10.32.0.27",
                                    "nodeName": "spr-3",
                                    "targetRef": {
                                        "kind": "Pod",
                                        "name": "coredns-5dd5756b68-7adfs",
                                        "namespace": "kube-system",
                                        "uid": "cb4b198f-9952-4eec-bfd4-f1abce34fdde"
                                    }
                                },
                            ],
                            "ports": [
                                {
                                    "name": "dns-tcp",
                                    "port": 53,
                                    "protocol": "TCP"
                                },
                            ],
                        },
                    ],
                },
                "Port",
                [
                    {
                        "addresses": ["10.32.0.27"],
                        "ports": [
                            ("dns-tcp", 53, "TCP"),
                        ],
                        "status": "Not Ready",
                        "status_group": StatusGroup.NOT_OK,
                    },
                ],
                None,
            ),
            (
                {
                    "subsets": [
                        {
                            "addresses": [],
                            "notReadyAddresses": [
                                {
                                    "ip": "10.32.0.27",
                                    "nodeName": "spr-3",
                                    "targetRef": {
                                        "kind": "Pod",
                                        "name": "coredns-5dd5756b68-7adfs",
                                        "namespace": "kube-system",
                                        "uid": "cb4b198f-9952-4eec-bfd4-f1abce34fdde"
                                    }
                                },
                            ],
                        },
                    ],
                },
                "NotAValidValueForexpand_subsets",
                [],
                None,
            ),
            (
                None,
                "None",
                [],
                None,
            ),
        )

        for obj, expand_subsets, expected_result, expected_exception in testdata:
            deep_set(cmtlib.cmtconfig, DictPath("Endpoints#expand_subsets"),
                     expand_subsets, create_path=True)
            try:
                tmp = fun(_obj=obj)
                if len(tmp) != len(expected_result):
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"   expand_subsets: {expand_subsets}\n" \
                              f"              len: {len(tmp)}\n" \
                              f"     expected len: {len(expected_result)}"
                    result = False
                    break
                for i, item in enumerate(expected_result):
                    for key, value in item.items():
                        result = deep_get(tmp[i], DictPath(key))
                        if len(tmp) != len(expected_result):
                            message = f"{fun.__name__}() did not yield expected result:\n" \
                                      f"   expand_subsets: {expand_subsets}\n" \
                                      f"           result: {key}: {result}\n" \
                                      f"  expected result: {key}: {value}"
                            result = False
                            break
                    if not result:
                        break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"   expand_subsets: {expand_subsets}\n" \
                                  f"        exception: {type(e)}\n" \
                                  f"          message: {str(e)}\n" \
                                  f"         expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"   expand_subsets: {expand_subsets}\n" \
                              f"        exception: {type(e)}\n" \
                              f"          message: {str(e)}\n" \
                              f"  expected result: {expected_result}"
                    result = False
                    break
    return message, result


def test_get_themearrays(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = infogetters.get_themearrays

    d = {
        "foo": "bar"
    }

    if result:
        try:
            tmp = fun(d)
            if tmp != d:
                message = f"{fun.__name__}() did not yield expected result:\n" \
                          f"           result: {tmp}\n" \
                          f"  expected result: {d}"
                result = False
        except Exception as e:
            message = f"{fun.__name__}() did not yield expected result:\n" \
                      f"        exception: {type(e)}\n" \
                      f"          message: {str(e)}\n" \
                      f"  expected result: {d}"
            result = False
    return message, result


tests: dict[tuple[str, ...], dict[str, Any]] = {
    ("process_value()",): {
        "callable": test_process_value,
        "result": None,
    },
    ("filter_data()",): {
        "callable": test_filter_data,
        "result": None,
    },
    ("transform_filter()",): {
        "callable": test_transform_filter,
        "result": None,
    },
    ("when_filter()",): {
        "callable": test_when_filter,
        "result": None,
    },
    ("transform_list()",): {
        "callable": test_transform_list,
        "result": None,
    },
    ("format_controller()",): {
        "callable": test_format_controller,
        "result": None,
    },
    ("get_auth_rule_info()",): {
        "callable": test_get_auth_rule_info,
        "result": None,
    },
    ("get_key_value_info()",): {
        "callable": test_get_key_value_info,
        "result": None,
    },
    ("get_limit_info()",): {
        "callable": test_get_limit_info,
        "result": None,
    },
    ("get_obj_dictlist()",): {
        "callable": test_get_obj_dictlist,
        "result": None,
    },
    ("get_obj_items()",): {
        "callable": test_get_obj_items,
        "result": None,
    },
    ("get_obj_key_value()",): {
        "callable": test_get_obj_key_value,
        "result": None,
    },
    ("get_obj_list()",): {
        "callable": test_get_obj_list,
        "result": None,
    },
    ("get_obj_regex()",): {
        "callable": test_get_obj_regex,
        "result": None,
    },
    ("get_obj_remap()",): {
        "callable": test_get_obj_remap,
        "result": None,
    },
    ("get_promrules_info()",): {
        "callable": test_get_promrules_info,
        "result": None,
    },
    ("get_rq_item_info()",): {
        "callable": test_get_rq_item_info,
        "result": None,
    },
    ("get_subsets_info()",): {
        "callable": test_get_subsets_info,
        "result": None,
    },
    ("get_themearrays()",): {
        "callable": test_get_themearrays,
        "result": None,
    },
}


def main() -> int:
    fail = 0
    success = 0
    verbose = False
    failed_testcases = []

    themefile = DEFAULT_THEME_FILE
    init_ansithemeprint(themefile=themefile)

    # How many non-prepare testcases do we have?
    testcount = sum(1 for i in tests if not deep_get(tests[i], DictPath("prepare"), False))
    start_at_task = 0
    end_at_task = testcount

    i = 1

    while i < len(sys.argv):
        opt = sys.argv[i]
        optarg = None
        if i + 1 < len(sys.argv):
            optarg = sys.argv[i + 1]
        if opt == "--start-at":
            if not (isinstance(optarg, str) and optarg.isnumeric()):
                raise ValueError("--start-at TASK requires an integer "
                                 f"in the range [0,{testcount}]")
            start_at_task = int(optarg)
            i += 1
        elif opt == "--end-at":
            if not (isinstance(optarg, str) and optarg.isnumeric()):
                raise ValueError(f"--end-at TASK requires an integer in the range [0,{testcount}]")
            end_at_task = int(optarg)
            i += 1
        else:
            sys.exit(f"Unknown argument: {opt}")
        i += 1

    cmtlib.cmtconfig = cmtlib.read_cmtconfig()

    for i, test in enumerate(tests):
        if i < start_at_task:
            continue
        if i > end_at_task:
            break
        ansithemeprint([ANSIThemeStr(f"[{i:03}/{testcount - 1:03}]", "emphasis"),
                        ANSIThemeStr(f" {', '.join(test)}:", "default")])
        message, result = tests[test]["callable"](verbose=verbose)
        if message:
            ansithemeprint([ANSIThemeStr("  FAIL", "error"),
                            ANSIThemeStr(f": {message}", "default")])
        else:
            ansithemeprint([ANSIThemeStr("  PASS", "success")])
            success += 1
        tests[test]["result"] = result
        if not result:
            fail += 1
            failed_testcases.append(f"{i}: {', '.join(test)}")

    ansithemeprint([ANSIThemeStr("\nSummary:", "header")])
    if fail:
        ansithemeprint([ANSIThemeStr(f"  FAIL: {fail}", "error")])
    else:
        ansithemeprint([ANSIThemeStr(f"  FAIL: {fail}", "unknown")])
    ansithemeprint([ANSIThemeStr(f"  PASS: {success}", "success")])

    if fail:
        ansithemeprint([ANSIThemeStr("\nFailed testcases:", "header")])
        for testcase in failed_testcases:
            ansithemeprint([ANSIThemeStr("  • ", "separator"),
                            ANSIThemeStr(testcase, "default")], stderr=True)
        sys.exit(fail)

    return 0


if __name__ == "__main__":
    main()
