#! /usr/bin/env python3

# Requires: python3 (>= 3.11)
#
# Copyright the Cluster Management Toolkit for Kubernetes contributors.
# SPDX-License-Identifier: MIT

# pylint: disable=too-many-lines,missing-function-docstring,line-too-long

import builtins
from datetime import datetime, UTC
import importlib
import re
import sys
from typing import Any, cast
from collections.abc import Callable
from unittest import mock
import yaml

from clustermanagementtoolkit.cmtpaths import DEFAULT_THEME_FILE

from clustermanagementtoolkit.cmttypes import deep_get, DictPath, LogLevel, name_to_loglevel

from clustermanagementtoolkit.ansithemeprint import ANSIThemeStr
from clustermanagementtoolkit.ansithemeprint import ansithemeprint, init_ansithemeprint

from clustermanagementtoolkit import logparser as logparsers

from clustermanagementtoolkit.curses_helper import read_theme, ThemeStr, ThemeAttr, ThemeRef

real_import: Callable | None = None  # pylint: disable=invalid-name

import_override: dict = {}


def override_import(name: str, *args: list[Any], **kwargs: Any):
    global real_import
    retval, exception = import_override.get(name, (None, None))
    if exception:
        raise exception
    if retval:
        return retval
    real_import = cast(Callable, real_import)
    return real_import(name, *args, **kwargs)


def yaml_dump(data: Any, base_indent: int = 4) -> str:
    result = ""
    dump = yaml.dump(data)
    for line in dump.splitlines():
        result += f"{' '.ljust(base_indent)}{line}\n"
    return result


# pylint: disable-next=unused-argument
def test_import_validators(verbose: bool = False) -> tuple[str, bool]:
    global import_override  # pylint: disable=global-statement

    message = ""
    result = True

    if result:
        import_override = {"validators": (None, ModuleNotFoundError)}
        try:
            with mock.patch("builtins.__import__", side_effect=override_import):
                importlib.reload(logparsers)
        except Exception as e:  # pylint: disable=broad-except
            message = f"Overriding import validators failed; exception {e}"
            result = False

    if result:
        import_override = {"validators": (None, None)}
        try:
            with mock.patch("builtins.__import__", side_effect=override_import):
                importlib.reload(logparsers)
        except Exception as e:  # pylint: disable=broad-except
            message = f"Overriding import validators failed; exception {e}"
            result = False

    import_override = {}
    return message, result


# pylint: disable-next=unused-argument
def test_month_to_numerical(verbose: bool = False) -> tuple[str, bool]:
    verbose = False
    message = ""
    result = True

    fun = logparsers.month_to_numerical

    for indata in ("jan", "feb", "mar", "apr", "may", "jun",
                   "jul", "aug", "sep", "oct", "nov", "dec"):
        tmp = fun(indata)
        if tmp is None:
            message = f"{fun.__name__}() returned None with valid indata {indata}"
            result = False
        elif not isinstance(tmp, str):
            message = f"{fun.__name__}() returned wrong type ({type(tmp)}) " \
                      f"with valid indata {indata}, expected str"
            result = False
        else:
            if verbose:
                print(f"{tmp}: {indata.capitalize()}")

    if result:
        try:
            indata = "NOT A MONTH"
            fun(indata)
            message = f"{fun.__name__}() silently accepted invalid indata ({indata})"
            result = False
        except ValueError:
            pass

    return message, result


# pylint: disable-next=unused-argument
def generic_str_to_severity(valid_indata: tuple[str], fun: Callable,
                            verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    for indata in valid_indata:
        tmp = fun(indata)
        if tmp is None:
            message = f"{fun.__name__}() returned None with valid indata {indata}"
            result = False
        elif not isinstance(tmp, LogLevel):
            message = f"{fun.__name__}() returned wrong type ({type(tmp)}) " \
                      f"for valid indata {indata}, expected LogLevel"
            result = False
        else:
            if verbose:
                print(f"<{indata}>: {fun(indata)}")

    if result:
        # If we don't pass a default we should get None
        indata = "#"
        tmp = fun(indata)
        if tmp != LogLevel.DEFAULT:
            message = f"{fun.__name__}(default = None) returned {tmp} with " \
                      f"invalid indata ({indata}), expected LogLevel.DEFAULT"
            result = False

    if result:
        # If we pass a default we should get that default back if the severity is invalid
        tmp = fun(indata, default=LogLevel.NOTICE)
        if tmp is None:
            message = f"{fun.__name__}(default = LogLevel.NOTICE) returned None with " \
                      f"invalid indata ({indata}), expected LogLevel.NOTICE"
            result = False
        elif not isinstance(tmp, LogLevel):
            message = f"{fun.__name__}(default = LogLevel.NOTICE) returned wrong type " \
                      f"({type(tmp)}) with invalid indata {indata} with " \
                      "default = LogLevel.NOTICE, expected LogLevel"
            result = False
        elif tmp != LogLevel.NOTICE:
            message = f"{fun.__name__}(default = LogLevel.NOTICE) returned value ({repr(tmp)}) " \
                      f"with invalid indata {indata} with default = LogLevel.NOTICE, " \
                      "expected LogLevel.NOTICE"
            result = False

    return message, result


# pylint: disable-next=unused-argument
def test_letter_to_severity(verbose: bool = False) -> tuple[str, bool]:
    return generic_str_to_severity(valid_indata=("F", "E", "W", "N", "C", "I", "D"),
                                   fun=logparsers.letter_to_severity)


# pylint: disable-next=unused-argument
def test_str_3letter_to_severity(verbose: bool = False) -> tuple[str, bool]:
    return generic_str_to_severity(valid_indata=("ERR", "WRN", "INF", "DBG", "TRC"),
                                   fun=logparsers.str_3letter_to_severity)


# pylint: disable-next=unused-argument
def test_str_4letter_to_severity(verbose: bool = False) -> tuple[str, bool]:
    return generic_str_to_severity(valid_indata=("CRIT", "FATA", "ERRO", "WARN",
                                                 "NOTI", "SUCC", "INFO", "DEBU"),
                                   fun=logparsers.str_4letter_to_severity)


# pylint: disable-next=unused-argument
def test_str_to_severity(verbose: bool = False) -> tuple[str, bool]:
    return generic_str_to_severity(valid_indata=("fatal", "error", "eror", "warning", "warn",
                                                 "notice", "noti", "info", "debug", "debu",
                                                 "debug+foo", "debug+1", "level0", "level-2",
                                                 "LEVEL(-1)", "LEVEL(-2)"),
                                   fun=logparsers.str_to_severity)


# pylint: disable-next=unused-argument
def generic_lvl_to_severity(valid_indata: tuple[LogLevel], fun: Callable,
                            verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    for indata in valid_indata:
        tmp = fun(indata)
        if tmp is None:
            message = f"{fun.__name__}() returned None with valid indata {indata}"
            result = False
        elif not isinstance(tmp, str):
            message = f"{fun.__name__}() returned wrong type ({type(tmp)}) for " \
                      f"valid indata {indata}, expected str"
            result = False
        else:
            if verbose:
                print(f"<{indata}>: {fun(indata)}")

    if result:
        indata = -42
        tmp = fun(indata)
        if tmp is None:
            message = f"{fun.__name__}() returned None for invalid indata {indata}, " \
                      f"expected !ERROR IN LOGPARSER!"
            result = False
        elif tmp != "!ERROR IN LOGPARSER!":
            message = f"{fun.__name__}() returned {tmp} for invalid indata {indata}, " \
                      f"expected !ERROR IN LOGPARSER!"
            result = False

    return message, result


# pylint: disable-next=unused-argument
def test_lvl_to_letter_severity(verbose: bool = False) -> tuple[str, bool]:
    return generic_lvl_to_severity(valid_indata=(LogLevel.CRIT, LogLevel.ERR, LogLevel.WARNING,
                                                 LogLevel.NOTICE, LogLevel.INFO, LogLevel.DEBUG),
                                   fun=logparsers.lvl_to_letter_severity)


# pylint: disable-next=unused-argument
def test_lvl_to_4letter_severity(verbose: bool = False) -> tuple[str, bool]:
    return generic_lvl_to_severity(valid_indata=(LogLevel.CRIT, LogLevel.ERR, LogLevel.WARNING,
                                                 LogLevel.NOTICE, LogLevel.INFO, LogLevel.DEBUG),
                                   fun=logparsers.lvl_to_4letter_severity)


# pylint: disable-next=unused-argument
def test_lvl_to_word_severity(verbose: bool = False) -> tuple[str, bool]:
    return generic_lvl_to_severity(valid_indata=(LogLevel.CRIT, LogLevel.ERR, LogLevel.WARNING,
                                                 LogLevel.NOTICE, LogLevel.INFO, LogLevel.DEBUG),
                                   fun=logparsers.lvl_to_word_severity)


def test_match_block_end(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = logparsers.match_block_end

    if result:
        # Indata format:
        # (matchrule, name, expected_result, expected_exception)
        testdata: tuple[Any, ...] = (
            # EOF match, format_block_end=False.
            (
                # matchrules
                [
                    {
                        "matchtype": "eof",
                        "matchkey": None,
                        "format_block_end": False,
                    },
                ],
                # message
                None,
                # expected_result
                (False, False),
                # expected_exception
                None,
            ),
            # Not EOF match, None message, format_block_end=False.
            (
                # matchrules
                [
                    {
                        "matchtype": "contains",
                        "matchkey": None,
                        "format_block_end": False,
                    },
                ],
                # message
                None,
                # expected_result
                (True, False),
                # expected_exception
                None,
            ),
            # Empty match, format_block_end=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "empty",
                        "matchkey": None,
                        "format_block_end": True,
                    },
                ],
                # message
                "",
                # expected_result
                (False, True),
                # expected_exception
                None,
            ),
            # Empty match, format_block_end=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "empty",
                        "matchkey": None,
                        "format_block_end": True,
                    },
                ],
                # message
                "not empty",
                # expected_result
                (True, True),
                # expected_exception
                None,
            ),
            # Contains match, format_block_end=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "contains",
                        "matchkey": "a",
                        "format_block_end": True,
                    },
                ],
                # message
                "baz",
                # expected_result
                (False, True),
                # expected_exception
                None,
            ),
            # Contains match, format_block_end=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "contains",
                        "matchkey": "a",
                        "format_block_end": True,
                    },
                ],
                # message
                "not here",
                # expected_result
                (True, True),
                # expected_exception
                None,
            ),
            # Search match, format_block_end=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "search",
                        "matchkey": re.compile("a.*a"),
                        "format_block_end": True,
                    },
                ],
                # message
                "bar baz",
                # expected_result
                (False, True),
                # expected_exception
                None,
            ),
            # Search match, format_block_end=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "search",
                        "matchkey": re.compile("a.*a"),
                        "format_block_end": True,
                    },
                ],
                # message
                "foo",
                # expected_result
                (True, True),
                # expected_exception
                None,
            ),
            # Regex match, format_block_end=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "regex",
                        "matchkey": re.compile("bar"),
                        "format_block_end": True,
                    },
                ],
                # message
                "bar baz",
                # expected_result
                (False, True),
                # expected_exception
                None,
            ),
            # Match match, format_block_end=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "regex",
                        "matchkey": re.compile("bar"),
                        "format_block_end": True,
                    },
                ],
                # message
                "bar baz",
                # expected_result
                (False, True),
                # expected_exception
                None,
            ),
            # Match match, format_block_end=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "regex",
                        "matchkey": re.compile("bar"),
                        "format_block_end": True,
                    },
                ],
                # message
                "foo",
                # expected_result
                (True, True),
                # expected_exception
                None,
            ),
            # Ends with match, format_block_end=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "endswith",
                        "matchkey": "z",
                        "format_block_end": True,
                    },
                ],
                # message
                "baz",
                # expected_result
                (False, True),
                # expected_exception
                None,
            ),
            # Ends with match, format_block_end=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "endswith",
                        "matchkey": "z",
                        "format_block_end": True,
                    },
                ],
                # message
                "not ends with",
                # expected_result
                (True, True),
                # expected_exception
                None,
            ),
            # Exact match, format_block_end=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "exact",
                        "matchkey": "}",
                        "format_block_end": True,
                    },
                ],
                # message
                "}",
                # expected_result
                (False, True),
                # expected_exception
                None,
            ),
            # Exact match, format_block_end=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "exact",
                        "matchkey": "}",
                        "format_block_end": True,
                    },
                ],
                # message
                "Not exact}",
                # expected_result
                (True, True),
                # expected_exception
                None,
            ),
            # Exact match, format_block_end=False.
            (
                # matchrules
                [
                    {
                        "matchtype": "exact",
                        "matchkey": "}",
                        "format_block_end": False,
                    },
                ],
                # message
                "}",
                # expected_result
                (False, False),
                # expected_exception
                None,
            ),
            # Starts with match, format_block_end=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "startswith",
                        "matchkey": "b",
                        "format_block_end": True,
                    },
                ],
                # message
                "baz",
                # expected_result
                (False, True),
                # expected_exception
                None,
            ),
            # Starts with match, format_block_end=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "startswith",
                        "matchkey": "b",
                        "format_block_end": True,
                    },
                ],
                # message
                "foo",
                # expected_result
                (True, True),
                # expected_exception
                None,
            ),
            # No matchrules, empty message.
            (
                # matchrules
                [],
                # message
                "",
                # expected_result
                (True, False),
                # expected_exception
                None,
            ),
        )
        for matchrules, message, expected_result, expected_exception in testdata:
            try:
                if (tmp := fun(matchrules, message)) != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"     matchrules: {matchrules}\n" \
                              f"        message: {message}\n" \
                              f"         output: {tmp}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"     matchrules: {matchrules}\n" \
                                  f"        message: {message}\n" \
                                  f"      exception: {type(e)}\n" \
                                  f"       expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"     matchrules: {matchrules}\n" \
                              f"        message: {message}\n" \
                              f"      exception: {type(e)}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break
    return message, result


def test_match_block_start(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = logparsers.match_block_start

    if result:
        # Indata format:
        # (matchrule, name, line, expected_result, expected_exception)
        testdata: tuple[Any, ...] = (
            # Exact match, format_block_start=False.
            (
                # matchrules
                [
                    {
                        "matchtype": "exact",
                        "matchkey": "Running with config:",
                        "matchline": "any",
                        "format_block_start": False,
                    },
                ],
                # message
                "Running with config:",
                # line
                0,
                # expected_result
                (["Running with config:"], False),
                # expected_exception
                None,
            ),
            # Exact match, format_block_start=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "exact",
                        "matchkey": "Running with config:",
                        "matchline": "any",
                        "format_block_start": True,
                    },
                ],
                # message
                "Running with config:",
                # line
                0,
                # expected_result
                (["Running with config:"], True),
                # expected_exception
                None,
            ),
            # No Exact match, format_block_start=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "exact",
                        "matchkey": "Running with config:",
                        "matchline": "any",
                        "format_block_start": True,
                    },
                ],
                # message
                "Not exact match:",
                # line
                0,
                # expected_result
                ([], True),
                # expected_exception
                None,
            ),
            # Contains match, format_block_start=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "contains",
                        "matchkey": "with",
                        "matchline": "any",
                        "format_block_start": True,
                    },
                ],
                # message
                "Running with config:",
                # line
                0,
                # expected_result
                (["Running with config:"], True),
                # expected_exception
                None,
            ),
            # No Contains match, format_block_start=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "contains",
                        "matchkey": "foo",
                        "matchline": "any",
                        "format_block_start": True,
                    },
                ],
                # message
                "Not exact match:",
                # line
                0,
                # expected_result
                ([], True),
                # expected_exception
                None,
            ),
            # Ends with match, format_block_start=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "endswith",
                        "matchkey": "config:",
                        "matchline": "any",
                        "format_block_start": True,
                    },
                ],
                # message
                "Running with config:",
                # line
                0,
                # expected_result
                (["Running with config:"], True),
                # expected_exception
                None,
            ),
            # No Ends with match, format_block_start=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "endswith",
                        "matchkey": "foo",
                        "matchline": "any",
                        "format_block_start": True,
                    },
                ],
                # message
                "Not exact match:",
                # line
                0,
                # expected_result
                ([], True),
                # expected_exception
                None,
            ),
            # Starts with match, format_block_start=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "startswith",
                        "matchkey": "Running",
                        "matchline": "any",
                        "format_block_start": True,
                    },
                ],
                # message
                "Running with config:",
                # line
                0,
                # expected_result
                (["Running with config:"], True),
                # expected_exception
                None,
            ),
            # No Starts with match, format_block_start=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "startswith",
                        "matchkey": "foo",
                        "matchline": "any",
                        "format_block_start": True,
                    },
                ],
                # message
                "Not exact match:",
                # line
                0,
                # expected_result
                ([], True),
                # expected_exception
                None,
            ),
            # Search match, format_block_start=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "search",
                        "matchkey": re.compile("w..h"),
                        "matchline": "any",
                        "format_block_start": True,
                    },
                ],
                # message
                "Running with config:",
                # line
                0,
                # expected_result
                (["Running with config:"], True),
                # expected_exception
                None,
            ),
            # Search match, multiple groups, format_block_start=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "search",
                        "matchkey": re.compile("(.+w)(.*)"),
                        "matchline": "any",
                        "format_block_start": True,
                    },
                ],
                # message
                "Running with config:",
                # line
                0,
                # expected_result
                (["Running w", "ith config:"], True),
                # expected_exception
                None,
            ),
            # Not Search match, format_block_start=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "search",
                        "matchkey": re.compile("w.h"),
                        "matchline": "any",
                        "format_block_start": True,
                    },
                ],
                # message
                "Running with config:",
                # line
                0,
                # expected_result
                ([], True),
                # expected_exception
                None,
            ),
            # Match match, format_block_start=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "match",
                        "matchkey": re.compile("Running"),
                        "matchline": "any",
                        "format_block_start": True,
                    },
                ],
                # message
                "Running with config:",
                # line
                0,
                # expected_result
                (["Running with config:"], True),
                # expected_exception
                None,
            ),
            # Match match, multiple groups, format_block_start=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "match",
                        "matchkey": re.compile("(Running)(.*)"),
                        "matchline": "any",
                        "format_block_start": True,
                    },
                ],
                # message
                "Running with config:",
                # line
                0,
                # expected_result
                (["Running", " with config:"], True),
                # expected_exception
                None,
            ),
            # Not Match match, format_block_start=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "match",
                        "matchkey": re.compile("with"),
                        "matchline": "any",
                        "format_block_start": True,
                    },
                ],
                # message
                "Running with config:",
                # line
                0,
                # expected_result
                ([], True),
                # expected_exception
                None,
            ),
            # Match line first, line first, format_block_start=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "match",
                        "matchkey": re.compile("Running"),
                        "matchline": "first",
                        "format_block_start": True,
                    },
                ],
                # message
                "Running with config:",
                # line
                0,
                # expected_result
                (["Running with config:"], True),
                # expected_exception
                None,
            ),
            # Match line first, line not first, format_block_start=True.
            (
                # matchrules
                [
                    {
                        "matchtype": "match",
                        "matchkey": re.compile("with"),
                        "matchline": "first",
                        "format_block_start": True,
                    },
                ],
                # message
                "Running with config:",
                # line
                7,
                # expected_result
                ([], True),
                # expected_exception
                None,
            ),
        )
        for matchrules, message, line, expected_result, expected_exception in testdata:
            try:
                if (tmp := fun(matchrules, message, line)) != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"     matchrules: {matchrules}\n" \
                              f"        message: {message}\n" \
                              f"           line: {line}\n" \
                              f"         output: {tmp}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"     matchrules: {matchrules}\n" \
                                  f"        message: {message}\n" \
                                  f"           line: {line}\n" \
                                  f"      exception: {type(e)}\n" \
                                  f"       expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"     matchrules: {matchrules}\n" \
                              f"        message: {message}\n" \
                              f"           line: {line}\n" \
                              f"      exception: {type(e)}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break
    return message, result


def test_match_name(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = logparsers.match_name

    if result:
        # Indata format:
        # (matchrule, name, expected_result, expected_exception)
        testdata: tuple[Any, ...] = (
            ("", "foobar", True, None),
            ("^foo", "foobar", True, None),
            ("foo", "foobar", True, None),
            ("foo$", "foobar", False, None),
            ("^foobar$", "foobar", True, None),
            ("bar$", "foobar", True, None),
            ("foo", "bar", False, None),
        )
        for matchrule, name, expected_result, expected_exception in testdata:
            try:
                if (tmp := fun(matchrule, name)) != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"      matchrule: {matchrule}\n" \
                              f"           name: {name}\n" \
                              f"         output: {tmp}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"      matchrule: {matchrule}\n" \
                                  f"           name: {name}\n" \
                                  f"      exception: {type(e)}\n" \
                                  f"       expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"      matchrule: {matchrule}\n" \
                              f"           name: {name}\n" \
                              f"      exception: {type(e)}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break
    return message, result


def test_severity_to_string(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = logparsers.severity_to_string

    if result:
        # Indata format:
        # (lvl, severity_format, default, expected_result, expected_exception)
        testdata: tuple[Any, ...] = (
            (LogLevel.CRIT, "full", "info", "critical", None),
            (LogLevel.CRIT, "Full", "Info", "Critical", None),
            (LogLevel.CRIT, "FULL", "INFO", "CRITICAL", None),
            (LogLevel.CRIT, "4letter", "info", "crit", None),
            (LogLevel.CRIT, "4Letter", "Info", "Crit", None),
            (LogLevel.CRIT, "4LETTER", "INFO", "CRIT", None),
            (LogLevel.CRIT, "letter", "info", "c", None),
            (LogLevel.CRIT, "Letter", "Info", "C", None),
            (LogLevel.CRIT, "LETTER", "INFO", "C", None),
            (LogLevel.CRIT, "foobar", "info", "info", None),
        )
        for lvl, severity_format, default, expected_result, expected_exception in testdata:
            try:
                if (tmp := fun(lvl, severity_format, default)) != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"            lvl: {lvl}\n" \
                              f"severity_format: {severity_format}\n" \
                              f"        default: {default}\n" \
                              f"         output: {tmp}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break
            except Exception as e:
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"            lvl: {lvl}\n" \
                                  f"severity_format: {severity_format}\n" \
                                  f"        default: {default}\n" \
                                  f"      exception: {type(e)}\n" \
                                  f"       expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"            lvl: {lvl}\n" \
                              f"severity_format: {severity_format}\n" \
                              f"        default: {default}\n" \
                              f"      exception: {type(e)}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break
    return message, result


# pylint: disable-next=unused-argument
def generic_split_severity(valid_indata: tuple[str], fun: Callable,
                           verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True
    options = {"severity": {"default": "info"}}

    for indata in valid_indata:
        # indata is just a prefix; we want to test with a string prefixed by that prefix"
        indata = f"{indata} something or another"
        tmp = fun(indata, options=options)
        default = name_to_loglevel(deep_get(options, DictPath("severity#default")))
        if tmp is None:
            message = f"{fun.__name__}() returned None with valid indata {indata}"
            result = False
        elif not isinstance(tmp, tuple):
            message = f"{fun.__name__}() returned wrong type ({type(tmp)}) for valid indata " \
                      f"{indata}, expected (LogLevel, str)"
            result = False
        elif len(tmp) != 2:
            message = f"{fun.__name__}() return-value has length {len(tmp)} for valid indata " \
                      f"{indata}, expected 2"
            result = False
        elif not isinstance(tmp[0], LogLevel) or not isinstance(tmp[1], str):
            message = f"{fun.__name__}() returned wrong type ({type(tmp[0])}, {type(tmp[1])}) " \
                      f"for valid indata {indata}, expected (str, LogLevel)"
            result = False
        else:
            if verbose:
                print(f"<{indata}, options = {options}>: {fun(indata, options=options)}")

    if result:
        indata = "NOT A VALID PREFIX"
        tmp = fun(indata, options=options)
        if tmp is None:
            message = f"{fun.__name__}() returned None for invalid indata {indata}, " \
                      f"expected ({indata}, {options})"
            result = False
        elif not isinstance(tmp, tuple):
            message = f"{fun.__name__}() returned wrong type ({type(tmp)}) for invalid indata " \
                      f"{indata}, expected tuple"
            result = False
        elif len(tmp) != 2:
            message = f"{fun.__name__}() return-value has length {len(tmp)} for invalid indata " \
                      f"{indata}, expected 2"
            result = False
        elif not isinstance(tmp[0], LogLevel) or not isinstance(tmp[1], str):
            message = f"{fun.__name__}() returned wrong type ({type(tmp[0])}, {type(tmp[1])}) " \
                      f"for invalid indata {indata}, expected (LogLevel, str)"
            result = False
        elif tmp[0] != default or tmp[1] != indata:
            message = f"{fun.__name__}() returned wrong result ({tmp}) for invalid indata " \
                      f"{indata}, expected ({options}, {indata})"
            result = False

    return message, result


# pylint: disable-next=unused-argument
def test_split_bracketed_severity(verbose: bool = False) -> tuple[str, bool]:
    return generic_split_severity(valid_indata=("[fatal]", "[alert]", "[error]", "[err]",
                                                "[warning]", "[warn]", "[notice]", "[info]",
                                                "[system]", "[note]", "[debug]",
                                                "[notavalidseverity]"),
                                  fun=logparsers.split_bracketed_severity, verbose=verbose)


# pylint: disable-next=unused-argument
def test_custom_override_severity(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = logparsers.custom_override_severity

    if result:
        testdata: tuple[Any, ...] = (
            # Indata format:
            # (message, severity, options, expected_result, expected_exception)
            (
                '"Warning: cluster.x-k8s.io/v1beta1 Machine is deprecated; '
                'use cluster.x-k8s.io/v1beta2 Machine', LogLevel.INFO,
                {
                    "options": {
                        "severity": {
                            "overrides": [
                                {
                                    "matchtype": "startswith",
                                    "matchkey": "\"Warning: ",
                                    "loglevel": "warning",
                                },
                            ],
                        },
                    },
                },
                (LogLevel.WARNING, '"Warning: cluster.x-k8s.io/v1beta1 Machine is deprecated; '
                 'use cluster.x-k8s.io/v1beta2 Machine'),
                None,
            ),
            (
                '"Warning: cluster.x-k8s.io/v1beta1 Machine is deprecated; '
                'use cluster.x-k8s.io/v1beta2 Machine', LogLevel.INFO,
                {
                    "options": {
                        "severity": {
                            "overrides": [
                                {
                                    "matchtype": "startswith",
                                    "matchkey": "\"arning: ",
                                    "loglevel": "warning",
                                },
                            ],
                        },
                    },
                },
                (LogLevel.INFO, '"Warning: cluster.x-k8s.io/v1beta1 Machine is deprecated; '
                 'use cluster.x-k8s.io/v1beta2 Machine'),
                None,
            ),
            (
                [ThemeStr('"Warning: cluster.x-k8s.io/v1beta1 Machine is deprecated; '
                          'use cluster.x-k8s.io/v1beta2 Machine',
                          ThemeAttr("main", "default"))], LogLevel.INFO,
                {
                    "options": {
                        "severity": {
                            "overrides": [
                                {
                                    "matchtype": "startswith",
                                    "matchkey": "\"Warning: ",
                                    "loglevel": "warning",
                                },
                            ],
                        },
                    },
                },
                (LogLevel.WARNING,
                 [ThemeStr('"Warning: cluster.x-k8s.io/v1beta1 Machine is deprecated; '
                           'use cluster.x-k8s.io/v1beta2 Machine',
                           ThemeAttr("logview", "severity_warning"))]),
                None,
            ),
            (
                '"Warning: cluster.x-k8s.io/v1beta1 Machine is deprecated; '
                'use cluster.x-k8s.io/v1beta2 Machine', LogLevel.INFO,
                {
                    "options": {
                        "severity": {
                            "overrides": [
                                {
                                    "matchtype": "endswith",
                                    "matchkey": "Machine",
                                    "loglevel": "debug",
                                },
                            ],
                        },
                    },
                },
                (LogLevel.DEBUG, '"Warning: cluster.x-k8s.io/v1beta1 Machine is deprecated; '
                 'use cluster.x-k8s.io/v1beta2 Machine'),
                None,
            ),
            (
                '"Warning: cluster.x-k8s.io/v1beta1 Machine is deprecated; '
                'use cluster.x-k8s.io/v1beta2 Machine', LogLevel.INFO,
                {
                    "options": {
                        "severity": {
                            "overrides": [
                                {
                                    "matchtype": "endswith",
                                    "matchkey": "Machin",
                                    "loglevel": "debug",
                                },
                            ],
                        },
                    },
                },
                (LogLevel.INFO, '"Warning: cluster.x-k8s.io/v1beta1 Machine is deprecated; '
                 'use cluster.x-k8s.io/v1beta2 Machine'),
                None,
            ),
            (
                '"Warning: cluster.x-k8s.io/v1beta1 Machine is deprecated; '
                'use cluster.x-k8s.io/v1beta2 Machine', LogLevel.INFO,
                {
                    "options": {
                        "severity": {
                            "overrides": [
                                {
                                    "matchtype": "contains",
                                    "matchkey": "deprecated",
                                    "loglevel": "notice",
                                },
                            ],
                        },
                    },
                },
                (LogLevel.NOTICE, '"Warning: cluster.x-k8s.io/v1beta1 Machine is deprecated; '
                 'use cluster.x-k8s.io/v1beta2 Machine'),
                None,
            ),
            (
                '"Warning: cluster.x-k8s.io/v1beta1 Machine is deprecated; '
                'use cluster.x-k8s.io/v1beta2 Machine', LogLevel.INFO,
                {
                    "options": {
                        "severity": {
                            "overrides": [
                                {
                                    "matchtype": "contains",
                                    "matchkey": "dprecated",
                                    "loglevel": "notice",
                                },
                            ],
                        },
                    },
                },
                (LogLevel.INFO, '"Warning: cluster.x-k8s.io/v1beta1 Machine is deprecated; '
                 'use cluster.x-k8s.io/v1beta2 Machine'),
                None,
            ),
            (
                'warning', LogLevel.INFO,
                {
                    "options": {
                        "severity": {
                            "overrides": [
                                {
                                    "matchtype": "exact",
                                    "matchkey": "Warning",
                                    "loglevel": "warning",
                                },
                            ],
                        },
                    },
                },
                (LogLevel.INFO, 'warning'),
                None,
            ),
            (
                'Warning', LogLevel.INFO,
                {
                    "options": {
                        "severity": {
                            "overrides": [
                                {
                                    "matchtype": "exact",
                                    "matchkey": "Warning",
                                    "loglevel": "warning",
                                },
                            ],
                        },
                    },
                },
                (LogLevel.WARNING, 'Warning'),
                None,
            ),
            (
                'Warning', LogLevel.INFO,
                {
                    "options": {
                        "overrides": [
                            {
                                "matchtype": "regex",
                                "matchkey": re.compile("rn"),
                                "loglevel": "warning",
                            },
                        ],
                    },
                },
                (LogLevel.INFO, 'Warning'),
                None,
            ),
            (
                'Warning', LogLevel.INFO,
                {
                    "options": {
                        "severity": {
                            "overrides": [
                                {
                                    "matchtype": "regex",
                                    "matchkey": re.compile(".*rn"),
                                    "loglevel": "warning",
                                },
                            ],
                        },
                    },
                },
                (LogLevel.WARNING, 'Warning'),
                None,
            ),
            (
                'Warning', LogLevel.INFO,
                {
                    "options": {
                        "severity": {
                            "overrides": [
                                {
                                    "matchtype": "foobar",
                                    "matchkey": re.compile(".*rn"),
                                    "loglevel": "warning",
                                },
                            ],
                        },
                    },
                },
                (LogLevel.INFO, 'Warning'),
                None,
            ),
        )

        for message, severity, kwargs, expected_result, expected_exception in testdata:
            try:
                if (tmp := fun(message, severity, **kwargs)) != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"        message: {message}\n" \
                              f"       severity: {severity}\n" \
                              f"        options: {kwargs}\n" \
                              f"         output: {tmp}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break
            except Exception as e:  # pylint: disable=broad-except
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"        message: {message}\n" \
                                  f"       severity: {severity}\n" \
                                  f"        options: {kwargs}\n" \
                                  f"      exception: {type(e)}\n" \
                                  f"       expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"        message: {message}\n" \
                              f"       severity: {severity}\n" \
                              f"        options: {kwargs}\n" \
                              f"      exception: {type(e)}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break

    return message, result


# pylint: disable-next=unused-argument
def test_seconds_severity_facility(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = logparsers.seconds_severity_facility

    if result:
        testdata: tuple[Any, ...] = (
            # Indata format:
            # (message, options, expected_result, expected_exception)
            ("[     0.000111s]  INFO ThreadId(01) linkerd2_proxy: "
             "release 2.364.0 (e5de317) by linkerd on 2026-07-29T06:18:25Z", {},
             ("ThreadId(01)", LogLevel.INFO,
              [ThemeStr('[     0.000111s] ', ThemeAttr('logview', 'timestamp'), False),
               ThemeStr('linkerd2_proxy: release 2.364.0 (e5de317) by linkerd '
                        'on 2026-07-29T06:18:25Z',
                        ThemeAttr('logview', 'severity_info'), False)], []),
             None),
            ("[     0.004117s]  WARN ThreadId(01) "
             "dst:controller{addr=localhost:8086}:endpoint{addr=127.0.0.1:8086}: "
             "linkerd_reconnect: Failed to connect error=endpoint 127.0.0.1:8086: "
             "Connection refused (os error 111) error.sources=[Connection refused "
             "(os error 111)]", {},
             ("ThreadId(01)", LogLevel.WARNING,
              [ThemeStr('[     0.004117s] ', ThemeAttr('logview', 'timestamp'), False),
               ThemeStr('dst:controller{addr=localhost:8086}:endpoint{addr=127.0.0.1:8086}: '
                        'linkerd_reconnect: Failed to connect error=endpoint 127.0.0.1:8086: '
                        'Connection refused (os error 111) error.sources=[Connection refused '
                        '(os error 111)]',
                        ThemeAttr('logview', 'severity_warning'), False)], []),
             None),
        )

        for message, kwargs, expected_result, expected_exception in testdata:
            try:
                if (tmp := fun(message, **kwargs)) != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"        message: {message}\n" \
                              f"        options: {kwargs}\n" \
                              f"         output: {tmp}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break
            except Exception as e:  # pylint: disable=broad-except
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"        message: {message}\n" \
                                  f"        options: {kwargs}\n" \
                                  f"      exception: {type(e)}\n" \
                                  f"       expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"        message: {message}\n" \
                              f"        options: {kwargs}\n" \
                              f"      exception: {type(e)}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break

    return message, result


# pylint: disable-next=unused-argument
def test_is_timestamp(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    valid_indata = (
        "1.677757754464991e+09",
        "2020-02-20 13:47:41",
        "2020-02-20 13.47.41",
        "2020-02-20 13:47:41Z",
        "2020-02-20 13.47.41Z",
        "2020-02-20 13:47:41.224Z",
        "2020-02-20 13:47:41,224Z",
        "2020-02-20 13.47.41.224Z",
        "2020-02-20 13.47.41,224Z",
        "2020-02-20 13:47:41.22422424 +03:00",
        "2020-02-20 13:47:41,22422424 +03:00",
        "2020-02-20 13.47.41.22422424 +03:00",
        "2020-02-20 13.47.41,22422424 +03:00",
        "2020-02-20 13:47:41.22422424 -03:00",
        "2020-02-20 13:47:41,22422424 -03:00",
        "2020-02-20 13.47.41.22422424 -03:00",
        "2020-02-20 13.47.41,22422424 -03:00",
        "2020-02-20 13:47:41.22422424 +03.00",
        "2020-02-20 13:47:41,22422424 +03.00",
        "2020-02-20 13.47.41.22422424 +03.00",
        "2020-02-20 13.47.41,22422424 +03.00",
        "2020-02-20 13:47:41.22422424 -03.00",
        "2020-02-20 13:47:41,22422424 -03.00",
        "2020-02-20 13.47.41.22422424 -03.00",
        "2020-02-20 13.47.41,22422424 -03.00",
        "2020-02-20 13:47:41.224224 +03:00",
        "2020-02-20 13:47:41,224224 +03:00",
        "2020-02-20 13.47.41.224224 +03:00",
        "2020-02-20 13.47.41,224224 +03:00",
        "2020-02-20 13:47:41.224224 -03:00",
        "2020-02-20 13:47:41,224224 -03:00",
        "2020-02-20 13.47.41.224224 -03:00",
        "2020-02-20 13.47.41,224224 -03:00",
        "2020-02-20 13:47:41.224224 +03.00",
        "2020-02-20 13:47:41,224224 +03.00",
        "2020-02-20 13.47.41.224224 +03.00",
        "2020-02-20 13.47.41,224224 +03.00",
        "2020-02-20 13:47:41.224224 -03.00",
        "2020-02-20 13:47:41,224224 -03.00",
        "2020-02-20 13.47.41.224224 -03.00",
        "2020-02-20 13.47.41,224224 -03.00",
        "2020-02-20 13:47:41.224 +03:00",
        "2020-02-20 13:47:41,224 +03:00",
        "2020-02-20 13.47.41.224 +03:00",
        "2020-02-20 13.47.41,224 +03:00",
        "2020-02-20 13:47:41.224 -03:00",
        "2020-02-20 13:47:41,224 -03:00",
        "2020-02-20 13.47.41.224 -03:00",
        "2020-02-20 13.47.41,224 -03:00",
        "2020-02-20 13:47:41.224 +03.00",
        "2020-02-20 13:47:41,224 +03.00",
        "2020-02-20 13.47.41.224 +03.00",
        "2020-02-20 13.47.41,224 +03.00",
        "2020-02-20 13:47:41.224 -03.00",
        "2020-02-20 13:47:41,224 -03.00",
        "2020-02-20 13.47.41.224 -03.00",
        "2020-02-20 13.47.41,224 -03.00",
        "2020-02-20 13:47:41.224233",
        "2020-02-20 13:47:41,224233",
        "2020-02-20 13:47:41.224233Z",
        "2020-02-20 13:47:41,224233Z",
        "2020-02-20 13:47:41.22423343",
        "2020-02-20 13:47:41,22423343",
        "2020-02-20 13:47:41.22423343Z",
        "2020-02-20 13:47:41,22423343Z",
    )

    invalid_indata = (
        "2020%02%20 13:47:41",
        "2020-02-20 113.47.41",
    )

    fun = logparsers.is_timestamp

    for indata in valid_indata:
        tmp = fun(indata)
        if not tmp:
            message = f"{fun.__name__}() returned False with valid indata {indata}"
            result = False
            break

    for indata in invalid_indata:
        tmp = fun(indata)
        if tmp:
            message = f"{fun.__name__}() returned True with invalid indata {indata}"
            result = False
            break

    return message, result


# pylint: disable-next=unused-argument
def test_split_iso_timestamp(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    valid_indata = (
        "[2020-02-07 13:12:24.224]",
        "[2020-02-07 13:12:24,224]",
        "2020-02-07T13:12:24.224Z",
        "2020-02-13T12:06:18.011345 +03:00",
        "2020-02-13T12:06:18.011345 -03:00",
        "2020-09-23T17:12:32.18396709+03:00",
        "2020-02-13T12:06:18.011345 +03:00",
        "2020-02-13T12:06:18.011345 -03:00",
        "2020-09-23T17:12:32.183967091+03:00",
        "2020-09-23T17:12:32.183967091-03:00",
        "2020-02-13 12:06:18+03:00",
        "2020-02-13 12:06:18-03:00",
        "[2020-02-13 12:06:18 +03:00]",
        "[2020-02-13 12:06:18 -03:00]",
        "2020-02-13T12:06:18+0300",
        "2020-02-13T12:06:18-0300",
        "2020-02-20 13:47:41.008416",
        "2020-02-20 13:47:41.008416:",
        "2020/02/20 13:47:41.008416",
        "2020-02-20 13:47:41.008416Z",
        "[2021-12-18T20:15:36Z]",
        "2021-12-18T20:15:36Z",
        "2020-02-20 13:47:41",
        "2020/02/20 13:47:41",
    )

    timestamp = datetime.now(UTC)
    fun = logparsers.split_iso_timestamp

    for indata in valid_indata:
        # indata is just a prefix; we want to test with a string prefixed by that prefix"
        indata = f"{indata} something or another"
        tmp = fun(indata, timestamp=timestamp)
        if tmp == (timestamp, indata):
            message = f"{fun.__name__} failed to split timestamp from valid indata {indata}"
            result = False
            break

    if result:
        indata = "something or another"
        tmp = fun(indata, timestamp=timestamp)
        if tmp != (timestamp, indata):
            message = f"{fun.__name__} did not return the indata {indata} unmodified"
            result = False

    return message, result


# pylint: disable-next=unused-argument
def test_strip_iso_timestamp(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    valid_indata = (
        "[2020-02-07 13:12:24.224]",
        "[2020-02-07 13:12:24,224]",
        "2020-02-07T13:12:24.224Z",
        "2020-02-13T12:06:18.011345 +03:00",
        "2020-02-13T12:06:18.011345 -03:00",
        "2020-09-23T17:12:32.18396709+03:00",
        "2020-02-13T12:06:18.011345 +03:00",
        "2020-02-13T12:06:18.011345 -03:00",
        "2020-09-23T17:12:32.183967091+03:00",
        "2020-09-23T17:12:32.183967091-03:00",
        "2020-02-13 12:06:18+03:00",
        "2020-02-13 12:06:18-03:00",
        "[2020-02-13 12:06:18 +03:00]",
        "[2020-02-13 12:06:18 -03:00]",
        "2020-02-13T12:06:18+0300",
        "2020-02-13T12:06:18-0300",
        "2020-02-20 13:47:41.008416",
        "2020-02-20 13:47:41.008416:",
        "2020/02/20 13:47:41.008416",
        "2020-02-20 13:47:41.008416Z",
        "[2021-12-18T20:15:36Z]",
        "2021-12-18T20:15:36Z",
        "2020-02-20 13:47:41",
        "2020/02/20 13:47:41",
    )

    fun = logparsers.strip_iso_timestamp

    for indata in valid_indata:
        # indata is just a prefix; we want to test with a string prefixed by that prefix"
        indata = f"{indata} something or another"
        tmp = fun(indata)
        if tmp == indata:
            message = f"{fun.__name__} failed to strip timestamp from valid indata {indata}"
            result = False
            break

    return message, result


# pylint: disable-next=unused-argument
def test_strip_iso_timestamp_with_tz(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = logparsers.strip_iso_timestamp_with_tz

    if result:
        testdata: tuple[Any, ...] = (
            # Indata format:
            # (string, expected_result, expected_exception)
            ("2020-02-20 13:47:01.531 GMT", "", None),
            ("2020-02-20 13:47:01.531 GMT with some other data", "with some other data", None),
            ("2020-02-20 13:47:01.531", "2020-02-20 13:47:01.531", None),
        )

        for string, expected_result, expected_exception in testdata:
            try:
                if (tmp := fun(string)) != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          input: {string}\n" \
                              f"         output: {tmp}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break
            except Exception as e:  # pylint: disable=broad-except
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"          input: {string}\n" \
                                  f"      exception: {type(e)}\n" \
                                  f"       expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          input: {string}\n" \
                              f"      exception: {type(e)}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break

    return message, result


# pylint: disable-next=unused-argument,too-many-locals
def test_iptables(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = logparsers.iptables

    if result:
        testdata: tuple[Any, ...] = (
            # Indata format:
            # (string, fold_msg, remnants, expected_result, expected_remnants, expected_exception)
            ("/sbin/iptables", [], False,
             [ThemeStr('/sbin/iptables',
                       ThemeAttr('types', 'iptables_programname'), False)], [], None),
            ("# Generated by iptables-save v1.8.7 on Wed Feb 28 15:20:53 2024", [], False,
             [ThemeStr('# Generated by iptables-save v1.8.7 on Wed Feb 28 15:20:53 2024',
              ThemeAttr('types', 'iptables_comment'), False)], [], None),
            ("*filter", [], False,
             [ThemeStr('*filter', ThemeAttr('types', 'iptables_table'), False)], [], None),
            ("*filter # Trailing comment", [], False,
             [ThemeStr('*filter', ThemeAttr('types', 'iptables_table'), False),
              ThemeStr(' ', ThemeAttr('types', 'iptables_comment'), False),
              ThemeStr('', ThemeAttr('types', 'iptables_comment'), False)], [], None),
            (":INPUT ACCEPT [402864269:151316188286]", [], False,
             [ThemeStr(':INPUT', ThemeAttr('types', 'iptables_chain'), False),
              ThemeStr(' ACCEPT', ThemeAttr('types', 'iptables_argument'), False),
              ThemeStr(' [402864269:151316188286]',
                       ThemeAttr('types', 'iptables_argument'), False)], [], None),
            ("COMMIT", [], False,
             [ThemeStr('COMMIT', ThemeAttr('types', 'iptables_command'), False)], [], None),
            ("-A DOCKER -i docker0 -j RETURN", [], False,
             [ThemeStr('-A', ThemeAttr('types', 'iptables_option'), False),
              ThemeStr(' DOCKER', ThemeAttr('types', 'iptables_argument'), False),
              ThemeStr(' -i', ThemeAttr('types', 'iptables_option'), False),
              ThemeStr(' docker0', ThemeAttr('types', 'iptables_argument'), False),
              ThemeStr(' -j', ThemeAttr('types', 'iptables_option'), False),
              ThemeStr(' RETURN', ThemeAttr('types', 'iptables_argument'), False)], [], None),
            ("-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE", [], False,
             [ThemeStr('-A', ThemeAttr('types', 'iptables_option'), False),
              ThemeStr(' POSTROUTING', ThemeAttr('types', 'iptables_argument'), False),
              ThemeStr(' -s', ThemeAttr('types', 'iptables_option'), False),
              ThemeStr(' 172.17.0.0/16', ThemeAttr('types', 'iptables_argument'), False),
              ThemeStr(' !', ThemeAttr('types', 'iptables_argument'), False),
              ThemeStr(' -o', ThemeAttr('types', 'iptables_option'), False),
              ThemeStr(' docker0', ThemeAttr('types', 'iptables_argument'), False),
              ThemeStr(' -j', ThemeAttr('types', 'iptables_option'), False),
              ThemeStr(' MASQUERADE', ThemeAttr('types', 'iptables_argument'), False)], [], None),
            ("-A OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER", [], False,
             [ThemeStr('-A', ThemeAttr('types', 'iptables_option'), False),
              ThemeStr(' OUTPUT', ThemeAttr('types', 'iptables_argument'), False),
              ThemeStr(' !', ThemeAttr('types', 'iptables_argument'), False),
              ThemeStr(' -d', ThemeAttr('types', 'iptables_option'), False),
              ThemeStr(' 127.0.0.0/8', ThemeAttr('types', 'iptables_argument'), False),
              ThemeStr(' -m', ThemeAttr('types', 'iptables_option'), False),
              ThemeStr(' addrtype', ThemeAttr('types', 'iptables_argument'), False),
              ThemeStr(' --dst-type', ThemeAttr('types', 'iptables_option'), False),
              ThemeStr(' LOCAL', ThemeAttr('types', 'iptables_argument'), False),
              ThemeStr(' -j', ThemeAttr('types', 'iptables_option'), False),
              ThemeStr(' DOCKER', ThemeAttr('types', 'iptables_argument'), False)], [], None),
        )

        for string, _remnants, fold_msg, expected_result, \
                _expected_remnants, expected_exception in testdata:
            try:
                _facility, _loglevel, tmp, _remnants = fun(string, [], fold_msg=fold_msg)
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          input: {string}\n" \
                              f"         output: {tmp}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break
            except Exception as e:  # pylint: disable=broad-except
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"          input: {string}\n" \
                                  f"      exception: {type(e)}\n" \
                                  f"       expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          input: {string}\n" \
                              f"      exception: {type(e)}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break

    return message, result


# pylint: disable-next=unused-argument
def test_http(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = logparsers.http

    if result:
        testdata: tuple[Any, ...] = (
            # Indata format:
            # (string, fold_msg, expected_result, expected_remnants, expected_exception)
            ('::ffff:10.217.0.1 - - [06/May/2022 18:50:45] "GET / HTTP/1.1" 200 -',
             LogLevel.INFO, "", True, {},
             [ThemeRef('separators', 'ipv6address', False),
              ThemeRef('separators', 'ipv6address', False),
              ThemeStr('ffff', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv6address', False),
              ThemeStr('10', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('217', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('0', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('1', ThemeAttr('types', 'address'), False),
              ThemeStr(' - - ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('[06/May/2022:18:50:45]', ThemeAttr('logview', 'timestamp'), False),
              ThemeStr(' "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('GET ', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('/', ThemeAttr('logview', 'uri'), False),
              ThemeStr(' HTTP/1.1', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('" ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('200', ThemeAttr('logview', 'severity_notice'), False),
              ThemeStr(' -', ThemeAttr('logview', 'severity_info'), False)],
             None),
            ('::ffff:10.217.0.1 - - [06/May/2022 18:50:45] "GET / HTTP/1.1" 400 -',
             LogLevel.INFO, "", True, {},
             [ThemeRef('separators', 'ipv6address', False),
              ThemeRef('separators', 'ipv6address', False),
              ThemeStr('ffff', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv6address', False),
              ThemeStr('10', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('217', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('0', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('1', ThemeAttr('types', 'address'), False),
              ThemeStr(' - - ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('[06/May/2022:18:50:45]', ThemeAttr('logview', 'timestamp'), False),
              ThemeStr(' "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('GET ', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('/', ThemeAttr('logview', 'uri'), False),
              ThemeStr(' HTTP/1.1', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('" ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('400', ThemeAttr('logview', 'severity_error'), False),
              ThemeStr(' -', ThemeAttr('logview', 'severity_info'), False)], None),
            ('::ffff:10.217.0.1 - - [06/May/2022 18:50:45] "GET / HTTP/1.1" 300 -',
             LogLevel.INFO, "", True, {},
             [ThemeRef('separators', 'ipv6address', False),
              ThemeRef('separators', 'ipv6address', False),
              ThemeStr('ffff', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv6address', False),
              ThemeStr('10', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('217', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('0', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('1', ThemeAttr('types', 'address'), False),
              ThemeStr(' - - ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('[06/May/2022:18:50:45]', ThemeAttr('logview', 'timestamp'), False),
              ThemeStr(' "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('GET ', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('/', ThemeAttr('logview', 'uri'), False),
              ThemeStr(' HTTP/1.1', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('" ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('300', ThemeAttr('logview', 'severity_warning'), False),
              ThemeStr(' -', ThemeAttr('logview', 'severity_info'), False)], None),
            ('10.32.0.1 - - [20/Mar/2023:11:38:13 +0000] '
             '"GET /api/v1/series?match%5B%5D=collectd_gpu_sysman_frequency_mhz'
             '&start=1679311983&end=1679312283 HTTP/1.1" 404 528 "-" "Grafana/8.3.10" '
             '368 0.002 [monitoring-prometheus-k8s-9090] [] 10.40.0.30:9090 528 0.004 '
             '200 5997e385f9f1e248446d28a810c4',
             LogLevel.INFO, "", True, {"reformat_timestamps": True},
             [ThemeStr('10', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('32', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('0', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('1', ThemeAttr('types', 'address'), False),
              ThemeStr(' - - ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('[20/Mar/2023:11:38:13 +0000]', ThemeAttr('logview', 'timestamp'), False),
              ThemeStr(' "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('GET ', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('/api/v1/series?match%5B%5D=collectd_gpu_sysman_frequency_mhz&start=1679311983&end=1679312283', ThemeAttr('logview', 'uri'), False),  # noqa: E501 pylint: disable=line-too-long
              ThemeStr(' HTTP/1.1', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('" ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('404', ThemeAttr('logview', 'severity_error'), False),
              ThemeStr(' 528 "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('-', ThemeAttr('logview', 'uri'), False),
              ThemeStr('" "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('Grafana/8.3.10', ThemeAttr('logview', 'uri'), False),
              ThemeStr('"', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr(' 368 0.002 [monitoring-prometheus-k8s-9090] [] 10.40.0.30:9090 528 0.004 200 5997e385f9f1e248446d28a810c4', ThemeAttr('types', 'generic'), False)], None),  # noqa: E501 pylint: disable=line-too-long
            ('::ffff:10.217.0.1 - - [06/May/2022 18:50:45] "GET / HTTP/1.1" 200 -',
             LogLevel.INFO, "", True, {"reformat_timestamps": True},
             [ThemeRef('separators', 'ipv6address', False),
              ThemeRef('separators', 'ipv6address', False),
              ThemeStr('ffff', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv6address', False),
              ThemeStr('10', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('217', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('0', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('1', ThemeAttr('types', 'address'), False),
              ThemeStr(' - - ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('[06/May/2022:18:50:45]', ThemeAttr('logview', 'timestamp'), False),
              ThemeStr(' "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('GET ', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('/', ThemeAttr('logview', 'uri'), False),
              ThemeStr(' HTTP/1.1', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('" ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('200', ThemeAttr('logview', 'severity_notice'), False),
              ThemeStr(' -', ThemeAttr('logview', 'severity_info'), False)], None),
            ('10.244.0.1 - - [29/Jan/2022:10:34:20 +0000] "GET /v0/healthz HTTP/1.1" '
             '301 178 "-" "kube-probe/1.23"',
             LogLevel.INFO, "", True, {"reformat_timestamps": True},
             [ThemeStr('10', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('244', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('0', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('1', ThemeAttr('types', 'address'), False),
              ThemeStr(' - - ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('[29/Jan/2022:10:34:20 +0000]', ThemeAttr('logview', 'timestamp'), False),
              ThemeStr(' "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('GET ', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('/v0/healthz', ThemeAttr('logview', 'uri'), False),
              ThemeStr(' HTTP/1.1', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('" ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('301', ThemeAttr('logview', 'severity_warning'), False),
              ThemeStr(' 178 "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('-', ThemeAttr('logview', 'uri'), False),
              ThemeStr('" "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('kube-probe/1.23', ThemeAttr('logview', 'uri'), False),
              ThemeStr('"', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('', ThemeAttr('types', 'generic'), False)], None),
            ('[2022-12-17T21:59:10.447Z] "GET /ready HTTP/1.1" 200 - 0 5 0 - "-" '
             '"kube-probe/1.25" "0823108e-89da-41f6-9663-ff0e7003f098" "internalkourier" "-""',
             LogLevel.INFO, "", True, {},
             [ThemeStr('[2022-12-17T21:59:10.447Z] ', ThemeAttr('logview', 'timestamp'), False),
              ThemeStr('"', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('GET ', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('/ready', ThemeAttr('logview', 'uri'), False),
              ThemeStr(' HTTP/1.1', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('" ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('200', ThemeAttr('logview', 'severity_notice'), False),
              ThemeStr(' -', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr(' 0', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr(' 5', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr(' 0', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr(' - "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('-', ThemeAttr('logview', 'uri'), False),
              ThemeStr('" "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('kube-probe/1.25', ThemeAttr('logview', 'uri'), False),
              ThemeStr('" "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('0823108e-89da-41f6-9663-ff0e7003f098', ThemeAttr('logview', 'uri'), False),
              ThemeStr('" "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('internalkourier', ThemeAttr('logview', 'uri'), False),
              ThemeStr('" "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('-', ThemeAttr('logview', 'uri'), False),
              ThemeStr('"', ThemeAttr('logview', 'severity_info'), False)], None),
            ('[2022-12-17T21:59:10.447Z] "GET /ready HTTP/1.1" 300 - 0 5 0 - "-" '
             '"kube-probe/1.25" "0823108e-89da-41f6-9663-ff0e7003f098" "internalkourier" "-""',
             LogLevel.INFO, "", True, {},
             [ThemeStr('[2022-12-17T21:59:10.447Z] ', ThemeAttr('logview', 'timestamp'), False),
              ThemeStr('"', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('GET ', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('/ready', ThemeAttr('logview', 'uri'), False),
              ThemeStr(' HTTP/1.1', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('" ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('300', ThemeAttr('logview', 'severity_warning'), False),
              ThemeStr(' -', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr(' 0', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr(' 5', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr(' 0', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr(' - "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('-', ThemeAttr('logview', 'uri'), False),
              ThemeStr('" "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('kube-probe/1.25', ThemeAttr('logview', 'uri'), False),
              ThemeStr('" "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('0823108e-89da-41f6-9663-ff0e7003f098', ThemeAttr('logview', 'uri'), False),
              ThemeStr('" "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('internalkourier', ThemeAttr('logview', 'uri'), False),
              ThemeStr('" "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('-', ThemeAttr('logview', 'uri'), False),
              ThemeStr('"', ThemeAttr('logview', 'severity_info'), False)], None),
            ('[2022-12-17T21:59:10.447Z] "GET /ready HTTP/1.1" 404 - 0 5 0 - "-" '
             '"kube-probe/1.25" "0823108e-89da-41f6-9663-ff0e7003f098" "internalkourier" "-""',
             LogLevel.INFO, "", True, {},
             [ThemeStr('[2022-12-17T21:59:10.447Z] ', ThemeAttr('logview', 'timestamp'), False),
              ThemeStr('"', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('GET ', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('/ready', ThemeAttr('logview', 'uri'), False),
              ThemeStr(' HTTP/1.1', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('" ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('404', ThemeAttr('logview', 'severity_error'), False),
              ThemeStr(' -', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr(' 0', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr(' 5', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr(' 0', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr(' - "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('-', ThemeAttr('logview', 'uri'), False),
              ThemeStr('" "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('kube-probe/1.25', ThemeAttr('logview', 'uri'), False),
              ThemeStr('" "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('0823108e-89da-41f6-9663-ff0e7003f098', ThemeAttr('logview', 'uri'), False),
              ThemeStr('" "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('internalkourier', ThemeAttr('logview', 'uri'), False),
              ThemeStr('" "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('-', ThemeAttr('logview', 'uri'), False),
              ThemeStr('"', ThemeAttr('logview', 'severity_info'), False)], None),
            ('10.245.0.1 - - [01/Mar/2024:14:04:03 +0000] "GET /api/v1/status/buildinfo '
             'HTTP/1.1" 200 186 "-" "Grafana/8.5.27" 128 0.002 [monitoring-prometheus-k8s-9090] '
             '[] 10.245.96.3:9090 186 0.002 200 6931ce1fdbb3b5708d29add993693d80',
             LogLevel.INFO, "", True, {},
             [ThemeStr('10', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('245', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('0', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('1', ThemeAttr('types', 'address'), False),
              ThemeStr(' - - ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('[01/Mar/2024:14:04:03 +0000]', ThemeAttr('logview', 'timestamp'), False),
              ThemeStr(' "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('GET ', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('/api/v1/status/buildinfo', ThemeAttr('logview', 'uri'), False),
              ThemeStr(' HTTP/1.1', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('" ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('200', ThemeAttr('logview', 'severity_notice'), False),
              ThemeStr(' 186 "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('-', ThemeAttr('logview', 'uri'), False),
              ThemeStr('" "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('Grafana/8.5.27', ThemeAttr('logview', 'uri'), False),
              ThemeStr('"', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr(' 128 0.002 [monitoring-prometheus-k8s-9090] [] 10.245.96.3:9090 186 0.002 200 6931ce1fdbb3b5708d29add993693d80', ThemeAttr('types', 'generic'), False)], None),  # noqa: E501 pylint: disable=line-too-long
            ('10.245.96.15 - - [28/Feb/2024:16:25:59 +0000] "GET '
             '/sd-shared-gpu-7b5548d864-pz77r.png HTTP/1.1" 304 0 '
             '"http://sd-preview.val.cluster:27080/" "Mozilla/5.0 (X11; Linux x86_64; rv:123.0) '
             'Gecko/20100101 Firefox/123.0" "10.245.0.1"',
             LogLevel.INFO, "", True, {},
             [ThemeStr('10', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('245', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('96', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('15', ThemeAttr('types', 'address'), False),
              ThemeStr(' - - ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('[28/Feb/2024:16:25:59 +0000]', ThemeAttr('logview', 'timestamp'), False),
              ThemeStr(' "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('GET ', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('/sd-shared-gpu-7b5548d864-pz77r.png', ThemeAttr('logview', 'uri'), False),
              ThemeStr(' HTTP/1.1', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('" ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('304', ThemeAttr('logview', 'severity_warning'), False),
              ThemeStr(' 0 "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('http://sd-preview.val.cluster:27080/', ThemeAttr('logview', 'uri'), False),
              ThemeStr('" "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('Mozilla/5.0 (X11; Linux x86_64; rv:123.0) Gecko/20100101 Firefox/123.0',
                       ThemeAttr('logview', 'uri'), False),
              ThemeStr('"', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr(' "10.245.0.1"', ThemeAttr('types', 'generic'), False)], None),
            ('10.245.96.15 - - [28/Feb/2024:16:29:57 +0000] "GET / HTTP/1.1" 200 1026 "-" '
             '"Mozilla/5.0 (X11; Linux x86_64; rv:123.0) Gecko/20100101 Firefox/123.0" '
             '"10.245.0.1"',
             LogLevel.INFO, "", True, {},
             [ThemeStr('10', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('245', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('96', ThemeAttr('types', 'address'), False),
              ThemeRef('separators', 'ipv4address', False),
              ThemeStr('15', ThemeAttr('types', 'address'), False),
              ThemeStr(' - - ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('[28/Feb/2024:16:29:57 +0000]', ThemeAttr('logview', 'timestamp'), False),
              ThemeStr(' "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('GET ', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('/', ThemeAttr('logview', 'uri'), False),
              ThemeStr(' HTTP/1.1', ThemeAttr('logview', 'protocol'), False),
              ThemeStr('" ', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('200', ThemeAttr('logview', 'severity_notice'), False),
              ThemeStr(' 1026 "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('-', ThemeAttr('logview', 'uri'), False),
              ThemeStr('" "', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr('Mozilla/5.0 (X11; Linux x86_64; rv:123.0) Gecko/20100101 Firefox/123.0',
                       ThemeAttr('logview', 'uri'), False),
              ThemeStr('"', ThemeAttr('logview', 'severity_info'), False),
              ThemeStr(' "10.245.0.1"', ThemeAttr('types', 'generic'), False)], None),
        )

        for string, severity, facility, fold_msg, \
                options, expected_result, expected_exception in testdata:
            try:
                facility, severity, tmp = fun(string, severity=severity, facility=facility,
                                              fold_msg=fold_msg, options=options)
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          input: {string}\n" \
                              f"         output: {tmp}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break
            except Exception as e:  # pylint: disable=broad-except
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"          input: {string}\n" \
                                  f"      exception: {type(e)}\n" \
                                  f"       expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          input: {string}\n" \
                              f"      exception: {type(e)}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break

    return message, result


# pylint: disable-next=unused-argument
def test_split_glog(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = logparsers.split_glog

    if result:
        testdata: tuple[Any, ...] = (
            # Indata format:
            # (string, severity, facility, expected_result, expected_remnants, expected_exception)
            ('E0514 09:01:55.108028382       1 server_chttp2.cc:40] foo',
             LogLevel.INFO, "",
             ("server_chttp2.cc:40", LogLevel.ERR, "foo", [], True), None),
            ('I0511 14:31:10.500543       1 start.go:76] bar',
             LogLevel.INFO, "",
             ("start.go:76", LogLevel.INFO, "bar", [], True), None),
            ('I0511 14:31:10.500543       1 start.go:76]',
             LogLevel.INFO, "",
             ("start.go:76", LogLevel.INFO, "", [], True), None),
            ('I0417 09:32:43.32022-04-17T09:32:43.343052189Z 41605       1 tlsconfig.go:178] buggy',
             LogLevel.INFO, "",
             ("tlsconfig.go:178", LogLevel.INFO, "buggy", [], True), None),
            ('Not a match',
             LogLevel.INFO, "",
             ("", LogLevel.INFO, "Not a match", [], False), None),
            ('Not a match',
             None, "",
             ("", LogLevel.DEFAULT, "Not a match", [], False), None),
            ('ERROR: logging before flag.Parse: E0514 09:01:55.108028382       '
             '1 server_chttp2.cc:40] foo',
             LogLevel.INFO, "",
             ("server_chttp2.cc:40", LogLevel.ERR, "ERROR: logging before flag.Parse",
              [([ThemeStr('foo', ThemeAttr('logview', 'severity_error'), False)],
                LogLevel.ERR)], True), None),
        )

        for string, severity, facility, expected_result, expected_exception in testdata:
            try:
                tmp = fun(string, severity=severity, facility=facility)
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          input: {string}\n" \
                              f"         output: {tmp}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break
            except Exception as e:  # pylint: disable=broad-except
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"          input: {string}\n" \
                                  f"      exception: {type(e)}\n" \
                                  f"       expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          input: {string}\n" \
                              f"      exception: {type(e)}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break

    return message, result


# pylint: disable-next=unused-argument
def test_tab_separated(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = logparsers.tab_separated

    if result:
        # 2022-12-13T22:23:45.808Z\tINFO\tcontroller-runtime.metrics\tMetrics server is starting to listen\t{"addr": ":8080"}  # noqa: E501
        # 2022-12-13T22:23:45.808Z\tINFO\tsetup\tstarting manager
        # 1.677757754464991e+09\tINFO\tcontroller-runtime.metrics\tMetrics server is starting to listen\t{"addr": ":8080"}  # noqa: E501
        # Assumption: datetime\tSEVERITY\t{facility if lowercase, else message}[\tjson]
        # or
        #             secondssinceepoch\tSEVERITY\t{facility if lowercase, else message}[\tjson]
        testdata: tuple[Any, ...] = (
            # Indata format:
            # (string, severity, facility, fold_msg, options, expected_result, expected_exception)
            ('2022-12-13T22:23:45.808Z\tINFO\tcontroller-runtime.metrics\t'
             'Metrics server is starting to listen\t{"addr": ":8080"}',
             LogLevel.INFO, "",
             False, {},
             ('Metrics server is starting to listen',
              LogLevel.INFO, "controller-runtime.metrics",
              [([ThemeStr('{', ThemeAttr('types', 'yaml_punctuation'), False)], LogLevel.INFO),
               ([ThemeStr('  ', ThemeAttr('types', 'generic'), False),
                 ThemeStr('"addr"', ThemeAttr('types', 'yaml_key'), False),
                 ThemeStr(':', ThemeAttr('types', 'yaml_punctuation'), False),
                 ThemeStr(' ', ThemeAttr('types', 'generic'), False),
                 ThemeStr('":8080"', ThemeAttr('types', 'yaml_value'), False)], LogLevel.INFO),
               ([ThemeStr('}', ThemeAttr('types', 'yaml_punctuation'), False)], LogLevel.INFO)]),
             None),
            ('1.677757754464991e+09\tINFO\tcontroller-runtime.metrics\tMetrics server is starting '
             'to listen\t{"addr": ":8080"}',
             LogLevel.INFO, "",
             False, {},
             ('Metrics server is starting to listen',
              LogLevel.INFO, "controller-runtime.metrics",
              [([ThemeStr('{', ThemeAttr('types', 'yaml_punctuation'), False)], LogLevel.INFO),
               ([ThemeStr('  ', ThemeAttr('types', 'generic'), False),
                 ThemeStr('"addr"', ThemeAttr('types', 'yaml_key'), False),
                 ThemeStr(':', ThemeAttr('types', 'yaml_punctuation'), False),
                 ThemeStr(' ', ThemeAttr('types', 'generic'), False),
                 ThemeStr('":8080"', ThemeAttr('types', 'yaml_value'), False)], LogLevel.INFO),
               ([ThemeStr('}', ThemeAttr('types', 'yaml_punctuation'), False)], LogLevel.INFO)]),
             None),
            ('2022-12-13T22:23:45.808Z\tINFO\tsetup\tstarting manager',
             LogLevel.INFO, "",
             False, {},
             ('starting manager',
              LogLevel.INFO, "setup",
              [
              ]),
             None),
            ('2022-12-13T22:23:45.808Z\tINFO\tsetup\tfoo\t{"version": "v1.0"}',
             LogLevel.INFO, "",
             False, {"version": {"keys": ["version"]}},
             ('foo',
              LogLevel.INFO, "setup",
              [([ThemeStr('{', ThemeAttr('types', 'yaml_punctuation'), False)], LogLevel.INFO),
               ([ThemeStr('  ', ThemeAttr('types', 'generic'), False),
                 ThemeStr('"version"', ThemeAttr('types', 'yaml_key'), False),
                 ThemeStr(':', ThemeAttr('types', 'yaml_punctuation'), False),
                 ThemeStr(' ', ThemeAttr('types', 'generic'), False),
                 ThemeStr('"v1.0"', ThemeAttr('logview', 'severity_notice'), False)],
                LogLevel.INFO),
               ([ThemeStr('}', ThemeAttr('types', 'yaml_punctuation'), False)], LogLevel.INFO)]),
             None),
            ('2022-12-13T22:23:45.808Z\tINFO\tsetup\tfoo\t{"version: "v1.0"}',
             LogLevel.INFO, "",
             False, {},
             ('foo {"version: "v1.0"}',
              LogLevel.INFO, "setup",
              [
              ]),
             None),
            ('2022-12-13T22:23:45.808Z\tnot-severity\tsetup\tstarting manager',
             None, "",
             False, {},
             ('starting manager',
              LogLevel.INFO, "setup",
              [
              ]),
             None),
            ('2022-12-13T22:23:45.808Z\tINFO\tSETUP\tstarting manager',
             LogLevel.INFO, "",
             False, {},
             ('starting manager',
              LogLevel.INFO, "SETUP",
              [
              ]),
             None),
            ('INFO\tsetup\tstarting manager',
             LogLevel.INFO, "setup",
             False, {},
             ('INFO\tsetup\tstarting manager',
              LogLevel.INFO, "setup",
              [
              ]),
             None),
        )

        for string, severity, facility, fold_msg, options, \
                expected_result, expected_exception in testdata:
            try:
                expected_facility = expected_result[2]
                expected_severity = expected_result[1]
                expected_message = expected_result[0]
                expected_remnants = expected_result[3]
            except IndexError:
                expected_facility = ""
                expected_severity = LogLevel.DEBUG
                expected_message = ""
                expected_remnants = []
            try:
                facility_, severity_, message_, remnants_ = \
                    fun(string, severity=severity, facility=facility,
                        fold_msg=fold_msg, options=options)
                if facility_ != expected_facility or severity_ != expected_severity \
                        or message_ != expected_message or remnants_ != expected_remnants:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"        options: {options}\n" \
                              f"  input message: {string}\n" \
                              f" input facility: {facility}\n" \
                              f" input severity: {severity}\n" \
                              f"output facility: {facility_}\n" \
                              f"output severity: {severity_}\n" \
                              f" output message: {message_}\n" \
                              f"output remnants: {remnants_}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break
            except Exception as e:  # pylint: disable=broad-except
                raise
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"          input: {string}\n" \
                                  f"      exception: {type(e)}\n" \
                                  f"       expected: {expected_exception}"
                        result = False
                        break
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          input: {string}\n" \
                              f"      exception: {type(e)}\n" \
                              f"       expected: {expected_result}"
                    result = False
                    break

    return message, result


# pylint: disable-next=unused-argument
def test_split_json_style(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    # fun = logparsers.split_json_style

    message = "[TEST NOT IMPLEMENTED]"

    return message, result


# pylint: disable-next=unused-argument
def test_merge_message(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    # fun = logparsers.merge_message

    message = "[TEST NOT IMPLEMENTED]"

    return message, result


# pylint: disable-next=unused-argument
def test_split_json_style_raw(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    # fun = logparsers.split_json_style_raw

    message = "[TEST NOT IMPLEMENTED]"

    return message, result


# pylint: disable-next=unused-argument
def test_sysctl(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = logparsers.sysctl

    if result:
        # (message, options, expected_result, expected_exception)
        testdata: tuple[Any, ...] = (
            (
                "user.max_cgroup_namespaces = 125778",
                {},
                ("", LogLevel.INFO,
                 [ThemeStr("user", ThemeAttr("types", "key")),
                  ThemeRef("separators", "sysctl_key_components"),
                  ThemeStr("max_cgroup_namespaces", ThemeAttr("types", "key")),
                  ThemeRef("separators", "sysctl_keyvalue"),
                  ThemeStr("125778", ThemeAttr("types", "value"))], []), None),
            (
                "foo = bar = baz",
                {
                    "facility": "testfac",
                    "severity": LogLevel.WARNING,
                },
                ("testfac", LogLevel.WARNING, "foo = bar = baz", []), None),
        )

        for indata, kwargs, expected_result, expected_exception in testdata:
            try:
                tmp = fun(indata, **kwargs)
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          input: {indata}\n" \
                              f"         kwargs: {kwargs}\n" \
                              f"         output: {tmp}\n" \
                              f"       expected: {expected_result}\n"
                    result = False
            except Exception as e:  # pylint: disable=broad-except
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"          input: {indata}\n" \
                                  f"         kwargs: {kwargs}\n" \
                                  f"      exception: {type(e)}\n" \
                                  f"       expected: {expected_exception}"
                        result = False
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          input:\n" \
                              f"         kwargs: {kwargs}\n" \
                              f"{indata}" \
                              f"      exception: {type(e)}\n" \
                              f"       expected: {expected_result}\n"
                    result = False

    return message, result


# pylint: disable-next=unused-argument
def test_key_value(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = logparsers.key_value

    if result:
        testdata: tuple[Any, ...] = (
            # key=value
            (
                # message
                "foo=bar",
                # kwargs
                {},
                # expected_result
                [
                    ThemeStr("foo", ThemeAttr("types", "key"), False),
                    ThemeRef("separators", "keyvalue_log", False),
                    ThemeStr("bar", ThemeAttr("logview", "severity_info"), False),
                ],
                # expected_remnants
                [],
                # expected_exception
                None,
            ),
            # key=value barekey; allow_bare_keys not specified,
            (
                # message
                "foo=bar barekey",
                # kwargs
                {},
                # expected_result
                "foo=bar barekey",
                # expected_remnants
                [],
                # expected_exception
                None,
            ),
            # key=value barekey; allow_bare_keys=uppercase
            (
                # message
                "foo=bar barekey",
                # kwargs
                {
                    "options": {
                        "allow_bare_keys": "uppercase",
                    },
                },
                # expected_result
                "foo=bar barekey",
                # expected_remnants
                [],
                # expected_exception
                None,
            ),
            # key=value barekey; allow_bare_keys=capitalize
            (
                # message
                "foo=bar barekey",
                # kwargs
                {
                    "options": {
                        "allow_bare_keys": "capitalize",
                    },
                },
                # expected_result
                "foo=bar barekey",
                # expected_remnants
                [],
                # expected_exception
                None,
            ),
            # key=value barekey; allow_bare_keys=lowercase
            (
                # message
                "foo=bar barekey",
                # kwargs
                {
                    "options": {
                        "allow_bare_keys": "lowercase",
                    },
                },
                # expected_result
                [
                    ThemeStr("foo", ThemeAttr("types", "key"), False),
                    ThemeRef("separators", "keyvalue_log", False),
                    ThemeStr("bar", ThemeAttr("logview", "severity_info"), False),
                ],
                # expected_remnants
                [
                    ([ThemeStr("barekey", ThemeAttr("types", "key"), False)], LogLevel.INFO),
                ],
                # expected_exception
                None,
            ),
        )

        for indata, kwargs, expected_result, expected_remnants, expected_exception in testdata:
            try:
                _facility, _severity, themearray, remnants = fun(indata, **kwargs)
                if themearray != expected_result or remnants != expected_remnants:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"            input: {indata}\n" \
                              f"           kwargs: {kwargs}\n" \
                              f"           output: {themearray}\n" \
                              f"         remnants: {remnants}\n" \
                              f"         expected: {expected_result}\n" \
                              f"expected remnants: {expected_remnants}"
                    result = False
            except Exception as e:  # pylint: disable=broad-except
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"          input: {indata}" \
                                  f"         kwargs: {kwargs}\n" \
                                  f"      exception: {type(e)}\n" \
                                  f"       expected: {expected_exception}"
                        result = False
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          input: {indata}\n" \
                              f"         kwargs: {kwargs}\n" \
                              f"      exception: {type(e)}\n" \
                              f"       expected: {expected_result}\n" \
                              f"expected remnants: {expected_remnants}"
                    result = False

    return message, result


# pylint: disable-next=unused-argument
def test_key_value_with_leading_message(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = logparsers.key_value_with_leading_message

    if result:
        testdata: tuple[Any, ...] = (
            # Event occurred
            (
                # message
                '"Event occurred" object="" fieldPath="" kind="ServiceCIDR" '
                'apiVersion="networking.k8s.io/v1" type="Warning" '
                'reason="KubernetesDefaultServiceCIDRError" '
                'message="The default ServiceCIDR can not be created"',
                # kwargs
                {
                    "options": {},
                },
                # expected_result
                '"Event occurred"',
                # expected_remnants
                [
                    (
                        [ThemeStr('object', ThemeAttr('types', 'key'), False),
                         ThemeRef('separators', 'keyvalue_log', False),
                         ThemeStr('""', ThemeAttr('logview', 'severity_info'), False)],
                        LogLevel.INFO),
                    (
                        [ThemeStr('fieldPath', ThemeAttr('types', 'key'), False),
                         ThemeRef('separators', 'keyvalue_log', False),
                         ThemeStr('""', ThemeAttr('logview', 'severity_info'), False)],
                        LogLevel.INFO),
                    (
                        [ThemeStr('kind', ThemeAttr('types', 'key'), False),
                         ThemeRef('separators', 'keyvalue_log', False),
                         ThemeStr('"ServiceCIDR"', ThemeAttr('logview', 'severity_info'), False)],
                        LogLevel.INFO),
                    (
                        [ThemeStr('apiVersion', ThemeAttr('types', 'key'), False),
                         ThemeRef('separators', 'keyvalue_log', False),
                         ThemeStr('"networking.k8s.io/v1"',
                                  ThemeAttr('logview', 'severity_info'), False)],
                        LogLevel.INFO),
                    (
                        [ThemeStr('type', ThemeAttr('types', 'key'), False),
                         ThemeRef('separators', 'keyvalue_log', False),
                         ThemeStr('"Warning"', ThemeAttr('logview', 'severity_warning'), False)],
                        LogLevel.INFO),
                    (
                        [ThemeStr('reason', ThemeAttr('types', 'key'), False),
                         ThemeRef('separators', 'keyvalue_log', False),
                         ThemeStr('"KubernetesDefaultServiceCIDRError"',
                                  ThemeAttr('logview', 'severity_info'), False)],
                        LogLevel.INFO),
                    (
                        [ThemeStr('message', ThemeAttr('types', 'key'), False),
                         ThemeRef('separators', 'keyvalue_log', False),
                         ThemeStr('"The default ServiceCIDR can not be created"',
                                  ThemeAttr('logview', 'severity_info'), False)],
                        LogLevel.INFO),
                ],
                # expected_exception
                None,
            ),
            # regular key=value
            (
                # message
                "foo=bar",
                # kwargs
                {},
                # expected_result
                [
                    ThemeStr("foo", ThemeAttr("types", "key"), False),
                    ThemeRef("separators", "keyvalue_log", False),
                    ThemeStr("bar", ThemeAttr("logview", "severity_info"), False),
                ],
                # expected_remnants
                [],
                # expected_exception
                None,
            ),
        )

        for indata, kwargs, expected_result, expected_remnants, expected_exception in testdata:
            try:
                _facility, _severity, themearray, remnants = fun(indata, **kwargs)
                if themearray != expected_result or remnants != expected_remnants:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"            input: {indata}\n" \
                              f"           kwargs: {kwargs}\n" \
                              f"           output: {themearray}\n" \
                              f"         remnants: {remnants}\n" \
                              f"         expected: {expected_result}\n" \
                              f"expected remnants: {expected_remnants}"
                    result = False
            except Exception as e:  # pylint: disable=broad-except
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"          input: {indata}" \
                                  f"         kwargs: {kwargs}\n" \
                                  f"      exception: {type(e)}\n" \
                                  f"       expected: {expected_exception}"
                        result = False
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          input: {indata}\n" \
                              f"         kwargs: {kwargs}\n" \
                              f"      exception: {type(e)}\n" \
                              f"       expected: {expected_result}\n" \
                              f"expected remnants: {expected_remnants}"
                    result = False

    return message, result


# pylint: disable-next=unused-argument
def test_modinfo(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = logparsers.modinfo

    if result:
        testdata: tuple[Any, ...] = (
            ('filename:       '
             '/lib/modules/6.7.9-amd64/kernel/drivers/net/ethernet/intel/igc/igc.ko.xz', [
                 ThemeStr('filename', ThemeAttr('types', 'key'), False),
                 ThemeRef('separators', 'keyvalue', False),
                 ThemeStr('       ', ThemeAttr('types', 'generic'), False),
                 ThemeStr('/lib/modules/6.7.9-amd64/kernel/drivers/net/ethernet/'
                          'intel/igc/igc.ko.xz', ThemeAttr('types', 'value'), False)], None),
            ('license:        GPL v2', [
                ThemeStr('license', ThemeAttr('types', 'key'), False),
                ThemeRef('separators', 'keyvalue', False),
                ThemeStr('        ', ThemeAttr('types', 'generic'), False),
                ThemeStr('GPL v2', ThemeAttr('types', 'value'), False)], None),
            ('author:         Intel Corporation, <linux.nics@intel.com>', [
                ThemeStr('author', ThemeAttr('types', 'key'), False),
                ThemeRef('separators', 'keyvalue', False),
                ThemeStr('         ', ThemeAttr('types', 'generic'), False),
                ThemeStr('Intel Corporation, <linux.nics@intel.com>',
                         ThemeAttr('types', 'value'), False)], None),
            ('		EB:2E:B6:75:F9:B7:A2:4B:CA:DE:76:C3:76:6D:2D:CD:57:71:26:B6:',
             '\t\tEB:2E:B6:75:F9:B7:A2:4B:CA:DE:76:C3:76:6D:2D:CD:57:71:26:B6:', None),
            ('parm:           debug:Debug level (0=none,...,16=all) (int)', [
                ThemeStr('parm', ThemeAttr('types', 'key'), False),
                ThemeRef('separators', 'keyvalue', False),
                ThemeStr('           ', ThemeAttr('types', 'generic'), False),
                ThemeStr('debug:Debug level (0=none,...,16=all) (int)',
                         ThemeAttr('types', 'value'), False)], None),
        )

        for indata, expected_result, expected_exception in testdata:
            try:
                _facility, _severity, themearray, _remnants = fun(indata)
                if themearray != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          input: {indata}\n" \
                              f"         output:\n" \
                              f"{yaml_dump(themearray, base_indent=17)}\n" \
                              f"       expected:\n" \
                              f"{yaml_dump(expected_result, base_indent=17)}"
                    result = False
            except Exception as e:  # pylint: disable=broad-except
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"          input:\n" \
                                  f"{indata}" \
                                  f"      exception: {type(e)}\n" \
                                  f"       expected: {expected_exception}"
                        result = False
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          input:\n" \
                              f"{indata}" \
                              f"      exception: {type(e)}\n" \
                              f"       expected:\n" \
                              f"{yaml_dump(expected_result, base_indent=17)}"
                    result = False

    return message, result


# pylint: disable-next=unused-argument
def test_directory(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = logparsers.directory

    if result:
        testdata: tuple[Any, ...] = (
            ("./testdir:",
             LogLevel.INFO, "",
             ("", LogLevel.INFO, "./testdir:", []), None),
            ("total 8",
             LogLevel.INFO, "",
             ("", LogLevel.INFO, "total 8", []), None),
            ('drwx------  13 root root        4096 Mar 13 02:22 ./',
             LogLevel.INFO, "",
             ("", LogLevel.INFO,
              [ThemeStr('d', ThemeAttr('types', 'dir_type'), False),
               ThemeStr('rwx------', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr(' ', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('13', ThemeAttr('types', 'dir_linkcount'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('root', ThemeAttr('types', 'dir_owner'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('root', ThemeAttr('types', 'dir_group'), False),
               ThemeStr('        ', ThemeAttr('types', 'generic'), False),
               ThemeStr('4096', ThemeAttr('types', 'dir_size'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('Mar', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('13', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('02:22', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('.', ThemeAttr('types', 'dir_dir'), False),
               ThemeStr('/', ThemeAttr('types', 'dir_suffix'), False)],
              []), None),
            ('lrwxrwxrwx   1 root root          12 Mar 13 12:32 initctl -> /run/initctl|',
             LogLevel.INFO, "",
             ("", LogLevel.INFO,
              [ThemeStr('l', ThemeAttr('types', 'dir_type'), False),
               ThemeStr('rwxrwxrwx', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr(' ', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr('  ', ThemeAttr('types', 'generic'), False),
               ThemeStr('1', ThemeAttr('types', 'dir_linkcount'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('root', ThemeAttr('types', 'dir_owner'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('root', ThemeAttr('types', 'dir_group'), False),
               ThemeStr('          ', ThemeAttr('types', 'generic'), False),
               ThemeStr('12', ThemeAttr('types', 'dir_size'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('Mar', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('13', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('12:32', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('initctl', ThemeAttr('types', 'dir_symlink_name'), False),
               ThemeStr(' -> ', ThemeAttr('types', 'dir_symlink_link'), False),
               ThemeStr('/run/initctl', ThemeAttr('types', 'dir_pipe'), False),
               ThemeStr('|', ThemeAttr('types', 'dir_suffix'), False)],
              []), None),
            ('lrwxrwxrwx   1 root root          28 Mar 13 12:32 log '
             '-> /run/systemd/journal/dev-log=',
             LogLevel.INFO, "",
             ("", LogLevel.INFO,
              [ThemeStr('l', ThemeAttr('types', 'dir_type'), False),
               ThemeStr('rwxrwxrwx', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr(' ', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr('  ', ThemeAttr('types', 'generic'), False),
               ThemeStr('1', ThemeAttr('types', 'dir_linkcount'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('root', ThemeAttr('types', 'dir_owner'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('root', ThemeAttr('types', 'dir_group'), False),
               ThemeStr('          ', ThemeAttr('types', 'generic'), False),
               ThemeStr('28', ThemeAttr('types', 'dir_size'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('Mar', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('13', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('12:32', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('log', ThemeAttr('types', 'dir_symlink_name'), False),
               ThemeStr(' -> ', ThemeAttr('types', 'dir_symlink_link'), False),
               ThemeStr('/run/systemd/journal/dev-log', ThemeAttr('types', 'dir_socket'), False),
               ThemeStr('=', ThemeAttr('types', 'dir_suffix'), False)],
              []), None),
            ('brw-rw----   1 root disk      7,   0 Mar 13 12:32 loop0',
             LogLevel.INFO, "",
             ("", LogLevel.INFO,
              [ThemeStr('b', ThemeAttr('types', 'dir_type'), False),
               ThemeStr('rw-rw----', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr(' ', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr('  ', ThemeAttr('types', 'generic'), False),
               ThemeStr('1', ThemeAttr('types', 'dir_linkcount'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('root', ThemeAttr('types', 'dir_owner'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('disk', ThemeAttr('types', 'dir_group'), False),
               ThemeStr('      ', ThemeAttr('types', 'generic'), False),
               ThemeStr('7,   0', ThemeAttr('types', 'dir_size'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('Mar', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('13', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('12:32', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('loop0', ThemeAttr('types', 'dir_dev'), False)],
              []), None),
            ('crw-r-----   1 root kmem      1,   4 Mar 13 12:32 port',
             LogLevel.INFO, "",
             ("", LogLevel.INFO,
              [ThemeStr('c', ThemeAttr('types', 'dir_type'), False),
               ThemeStr('rw-r-----', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr(' ', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr('  ', ThemeAttr('types', 'generic'), False),
               ThemeStr('1', ThemeAttr('types', 'dir_linkcount'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('root', ThemeAttr('types', 'dir_owner'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('kmem', ThemeAttr('types', 'dir_group'), False),
               ThemeStr('      ', ThemeAttr('types', 'generic'), False),
               ThemeStr('1,   4', ThemeAttr('types', 'dir_size'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('Mar', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('13', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('12:32', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('port', ThemeAttr('types', 'dir_dev'), False)],
              []), None),
            ('lrwxrwxrwx   1 root root           4 Mar 13 12:32 rtc -> rtc0',
             LogLevel.INFO, "",
             ("", LogLevel.INFO,
              [ThemeStr('l', ThemeAttr('types', 'dir_type'), False),
               ThemeStr('rwxrwxrwx', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr(' ', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr('  ', ThemeAttr('types', 'generic'), False),
               ThemeStr('1', ThemeAttr('types', 'dir_linkcount'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('root', ThemeAttr('types', 'dir_owner'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('root', ThemeAttr('types', 'dir_group'), False),
               ThemeStr('           ', ThemeAttr('types', 'generic'), False),
               ThemeStr('4', ThemeAttr('types', 'dir_size'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('Mar', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('13', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('12:32', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('rtc', ThemeAttr('types', 'dir_symlink_name'), False),
               ThemeStr(' -> ', ThemeAttr('types', 'dir_symlink_link'), False),
               ThemeStr('rtc0', ThemeAttr('types', 'dir_file'), False)],
              []), None),
            ('drwxrwxrwt   2 root root          40 Mar 16 22:00 shm',
             LogLevel.INFO, "",
             ("", LogLevel.INFO,
              [ThemeStr('d', ThemeAttr('types', 'dir_type'), False),
               ThemeStr('rwxrwxrwt', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr(' ', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr('  ', ThemeAttr('types', 'generic'), False),
               ThemeStr('2', ThemeAttr('types', 'dir_linkcount'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('root', ThemeAttr('types', 'dir_owner'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('root', ThemeAttr('types', 'dir_group'), False),
               ThemeStr('          ', ThemeAttr('types', 'generic'), False),
               ThemeStr('40', ThemeAttr('types', 'dir_size'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('Mar', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('16', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('22:00', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('shm', ThemeAttr('types', 'dir_sticky'), False)],
              []), None),
            ('-rwxr-sr-x   1 root shadow     80376 Feb  4 22:28 chage',
             LogLevel.INFO, "",
             ("", LogLevel.INFO,
              [ThemeStr('-', ThemeAttr('types', 'dir_type'), False),
               ThemeStr('rwxr-sr-x', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr(' ', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr('  ', ThemeAttr('types', 'generic'), False),
               ThemeStr('1', ThemeAttr('types', 'dir_linkcount'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('root', ThemeAttr('types', 'dir_owner'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('shadow', ThemeAttr('types', 'dir_group'), False),
               ThemeStr('     ', ThemeAttr('types', 'generic'), False),
               ThemeStr('80376', ThemeAttr('types', 'dir_size'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('Feb', ThemeAttr('types', 'dir_date'), False),
               ThemeStr('  ', ThemeAttr('types', 'generic'), False),
               ThemeStr('4', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('22:28', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('chage', ThemeAttr('types', 'dir_file'), False)],
              []), None),
            ('prw-------   1 root              root           0 Mar 13 12:32 dmeventd-client',
             LogLevel.INFO, "",
             ("", LogLevel.INFO,
              [ThemeStr('p', ThemeAttr('types', 'dir_type'), False),
               ThemeStr('rw-------', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr(' ', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr('  ', ThemeAttr('types', 'generic'), False),
               ThemeStr('1', ThemeAttr('types', 'dir_linkcount'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('root', ThemeAttr('types', 'dir_owner'), False),
               ThemeStr('              ', ThemeAttr('types', 'generic'), False),
               ThemeStr('root', ThemeAttr('types', 'dir_group'), False),
               ThemeStr('           ', ThemeAttr('types', 'generic'), False),
               ThemeStr('0', ThemeAttr('types', 'dir_size'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('Mar', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('13', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('12:32', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('dmeventd-client', ThemeAttr('types', 'dir_pipe'), False)],
              []), None),
            ('srw-rw-rw-   1 root              root           0 Mar 13 12:32 rpcbind.sock=',
             LogLevel.INFO, "",
             ("", LogLevel.INFO,
              [ThemeStr('s', ThemeAttr('types', 'dir_type'), False),
               ThemeStr('rw-rw-rw-', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr(' ', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr('  ', ThemeAttr('types', 'generic'), False),
               ThemeStr('1', ThemeAttr('types', 'dir_linkcount'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('root', ThemeAttr('types', 'dir_owner'), False),
               ThemeStr('              ', ThemeAttr('types', 'generic'), False),
               ThemeStr('root', ThemeAttr('types', 'dir_group'), False),
               ThemeStr('           ', ThemeAttr('types', 'generic'), False),
               ThemeStr('0', ThemeAttr('types', 'dir_size'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('Mar', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('13', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('12:32', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('rpcbind.sock', ThemeAttr('types', 'dir_socket'), False),
               ThemeStr('=', ThemeAttr('types', 'dir_suffix'), False)],
              []), None),
            ('lrwxrwxrwx   1 root root          13 Mar 13 12:32 fd -> /proc/self/fd/',
             LogLevel.INFO, "",
             ("", LogLevel.INFO,
              [ThemeStr('l', ThemeAttr('types', 'dir_type'), False),
               ThemeStr('rwxrwxrwx', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr(' ', ThemeAttr('types', 'dir_permissions'), False),
               ThemeStr('  ', ThemeAttr('types', 'generic'), False),
               ThemeStr('1', ThemeAttr('types', 'dir_linkcount'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('root', ThemeAttr('types', 'dir_owner'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('root', ThemeAttr('types', 'dir_group'), False),
               ThemeStr('          ', ThemeAttr('types', 'generic'), False),
               ThemeStr('13', ThemeAttr('types', 'dir_size'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('Mar', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('13', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('12:32', ThemeAttr('types', 'dir_date'), False),
               ThemeStr(' ', ThemeAttr('types', 'generic'), False),
               ThemeStr('fd', ThemeAttr('types', 'dir_symlink_name'), False),
               ThemeStr(' -> ', ThemeAttr('types', 'dir_symlink_link'), False),
               ThemeStr('/proc/self/fd', ThemeAttr('types', 'dir_dir'), False),
               ThemeStr('/', ThemeAttr('types', 'dir_suffix'), False)],
              []), None),
            ('THIS IS NOT A DIR ENTRY',
             LogLevel.INFO, "",
             ("", LogLevel.INFO, "THIS IS NOT A DIR ENTRY", []), None),
        )

        for indata, severity, facility, expected_result, expected_exception in testdata:
            expected_severity, expected_facility, expected_themearray, expected_remnants = \
                expected_result
            try:
                tmp = fun(indata, severity=severity, facility=facility)
                severity_result, facility_result, themearray, remnants_result = tmp
                if tmp != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          input: {indata}\n" \
                              f"         output: {themearray}\n" \
                              f"       expected: {expected_themearray}"
                    result = False
            except Exception as e:  # pylint: disable=broad-except
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"          input:\n" \
                                  f"{indata}" \
                                  f"      exception: {type(e)}\n" \
                                  f"       expected: {expected_exception}"
                        result = False
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          input:\n" \
                              f"{indata}" \
                              f"      exception: {type(e)}\n" \
                              f"       expected:\n" \
                              f"{yaml_dump(expected_result, base_indent=17)}"
                    result = False

    return message, result


# pylint: disable-next=unused-argument
def test_custom_splitter(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = logparsers.custom_splitter

    if result:
        testdata: tuple[Any, ...] = (
            (
                "[2026-08-05T18:11:52Z INFO antrea-ovs]: Starting ovsdb-server",
                {
                    "options": {
                        "regex": re.compile(r"^\[\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ([A-Z]+?) ([^]]+)\]: (.*)"),  # noqa: E501 pylint: disable=line-too-long
                        "severity": {
                            "field": 1,
                            "transform": "str",
                        },
                        "facility": {
                            "fields": [
                                2,
                            ],
                        },
                        "message": {
                            "field": 3,
                        },
                    },
                },
                ("Starting ovsdb-server", LogLevel.INFO, "antrea-ovs"), None),
            # Multi-facility
            (
                "[2026-08-05T18:11:52Z INFO antrea-ovs]: <kernel> Starting ovsdb-server",
                {
                    "options": {
                        "regex": re.compile(r"^\[\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ([A-Z]+?) ([^]]+)\]: <([^>]+)> (.*)"),  # noqa: E501 pylint: disable=line-too-long
                        "severity": {
                            "field": 1,
                            "transform": "str",
                        },
                        "facility": {
                            "fields": [
                                2,
                                3,
                            ],
                            "separators": [
                                "|",
                            ],
                        },
                        "message": {
                            "field": 4,
                        },
                    },
                },
                ("Starting ovsdb-server", LogLevel.INFO, "antrea-ovs|kernel"), None),
            (
                "[2026-08-05T18:11:52Z INFO antrea-ovs]: Starting ovsdb-server",
                {
                    "options": {
                        "regex": re.compile(r"^\[\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ([A-Z]+?) ([^]]+)\]: (.*)"),  # noqa: E501 pylint: disable=line-too-long
                        "severity": {
                            "field": 1,
                            "transform": "4letter",
                        },
                        "facility": {
                            "fields": [
                                2,
                            ],
                        },
                        "message": {
                            "field": 3,
                        },
                    },
                },
                ("Starting ovsdb-server", LogLevel.INFO, "antrea-ovs"), None),
            (
                "[2026-08-05T18:11:52Z ERR antrea-ovs]: Starting ovsdb-server",
                {
                    "options": {
                        "regex": re.compile(r"^\[\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ([A-Z]+?) ([^]]+)\]: (.*)"),  # noqa: E501 pylint: disable=line-too-long
                        "severity": {
                            "field": 1,
                            "transform": "3letter",
                        },
                        "facility": {
                            "fields": [
                                2,
                            ],
                        },
                        "message": {
                            "field": 3,
                        },
                    },
                },
                ("Starting ovsdb-server", LogLevel.ERR, "antrea-ovs"), None),
            (
                "[2026-08-05T18:11:52Z F antrea-ovs]: Starting ovsdb-server",
                {
                    "options": {
                        "regex": re.compile(r"^\[\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ([A-Z]) ([^]]+)\]: (.*)"),  # noqa: E501 pylint: disable=line-too-long
                        "severity": {
                            "field": 1,
                            "transform": "letter",
                        },
                        "facility": {
                            "fields": [
                                2,
                            ],
                        },
                        "message": {
                            "field": 3,
                        },
                    },
                },
                ("Starting ovsdb-server", LogLevel.EMERG, "antrea-ovs"), None),
            (
                "[2026-08-05T18:11:52Z 2 antrea-ovs]: Starting ovsdb-server",
                {
                    "options": {
                        "regex": re.compile(r"^\[\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ([0-9]) ([^]]+)\]: (.*)"),  # noqa: E501 pylint: disable=line-too-long
                        "severity": {
                            "field": 1,
                            "transform": "int",
                        },
                        "facility": {
                            "fields": [
                                2,
                            ],
                        },
                        "message": {
                            "field": 3,
                        },
                    },
                },
                ("Starting ovsdb-server", LogLevel.CRIT, "antrea-ovs"), None),
            # Trying to transform int with non-int
            (
                "[2026-08-05T18:11:52Z a antrea-ovs]: Starting ovsdb-server",
                {
                    "options": {
                        "regex": re.compile(r"^\[\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ([a-z]) ([^]]+)\]: (.*)"),  # noqa: E501 pylint: disable=line-too-long
                        "severity": {
                            "field": 1,
                            "transform": "int",
                        },
                        "facility": {
                            "fields": [
                                2,
                            ],
                        },
                        "message": {
                            "field": 3,
                        },
                    },
                },
                ("Starting ovsdb-server", LogLevel.DEFAULT, "antrea-ovs"), None),
            # Trying to transform int with out of range int
            (
                "[2026-08-05T18:11:52Z 4096 antrea-ovs]: Starting ovsdb-server",
                {
                    "options": {
                        "regex": re.compile(r"^\[\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ (\d+) ([^]]+)\]: (.*)"),  # noqa: E501 pylint: disable=line-too-long
                        "severity": {
                            "field": 1,
                            "transform": "int",
                        },
                        "facility": {
                            "fields": [
                                2,
                            ],
                        },
                        "message": {
                            "field": 3,
                        },
                    },
                },
                ("Starting ovsdb-server", LogLevel.DEFAULT, "antrea-ovs"), None),
            # Invalid severity transform
            (
                "[2026-08-05T18:11:52Z INFO antrea-ovs]: Starting ovsdb-server",
                {
                    "options": {
                        "regex": re.compile(r"^\[\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ([A-Z]+?) ([^]]+)\]: (.*)"),  # noqa: E501 pylint: disable=line-too-long
                        "severity": {
                            "field": 1,
                            "transform": "foobar",
                        },
                        "facility": {
                            "fields": [
                                2,
                            ],
                        },
                        "message": {
                            "field": 3,
                        },
                    },
                },
                ("Starting ovsdb-server", LogLevel.DEFAULT, "antrea-ovs"), None),
            (
                "[2026-08-05T18:11:52Z INFO antrea-ovs]: Starting ovsdb-server",
                {
                    "options": {
                        "regex": re.compile(r"^\[\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ([A-Z]+?) ([^]]+)\]: (.*)"),  # noqa: E501 pylint: disable=line-too-long
                        "severity": {
                            "field": 4,
                            "transform": "str",
                        },
                        "facility": {
                            "fields": [
                                2,
                            ],
                        },
                        "message": {
                            "field": 3,
                        },
                    },
                },
                ("Starting ovsdb-server", LogLevel.DEFAULT, "antrea-ovs"), None),
            (
                "[2026-08-05T18:11:52Z INFO antrea-ovs]: Starting ovsdb-server",
                {
                    "options": {
                        "regex": re.compile(r"^\[\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ([A-Z]+?) ([^]]+)\]: (.*)"),  # noqa: E501 pylint: disable=line-too-long
                        "severity": {
                            "field": 1,
                            "transform": "str",
                        },
                        "facility": {
                            "fields": [
                                4,
                            ],
                        },
                        "message": {
                            "field": 3,
                        },
                    },
                },
                ("Starting ovsdb-server", LogLevel.INFO, ""), None),
            (
                "[2026-08-05T18:11:52Z INFO antrea-ovs]: Starting ovsdb-server",
                {
                    "options": {
                        "regex": re.compile(r"^\[\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ([A-Z]+?) ([^]]+)\]: (.*)"),  # noqa: E501 pylint: disable=line-too-long
                        "severity": {
                            "field": 1,
                            "transform": "str",
                        },
                        "facility": {
                            "fields": [
                                2,
                            ],
                        },
                        "message": {
                            "field": 4,
                        },
                    },
                },
                ("[2026-08-05T18:11:52Z INFO antrea-ovs]: Starting ovsdb-server",
                 LogLevel.DEFAULT, ""), None),
            # No match.
            (
                "Foobar",
                {
                    "options": {
                        "regex": re.compile(r"^\[\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ([A-Z]+?) ([^]]+)\]: (.*)"),  # noqa: E501 pylint: disable=line-too-long
                        "severity": {
                            "field": 1,
                            "transform": "str",
                        },
                        "facility": {
                            "fields": [
                                2,
                            ],
                        },
                        "message": {
                            "field": 3,
                        },
                    },
                },
                ("Foobar", LogLevel.DEFAULT, ""), None),
            # No regex
            (
                "[2026-08-05T18:11:52Z INFO antrea-ovs]: Starting ovsdb-server",
                {
                    "severity": LogLevel.INFO,
                    "facility": "foo",
                    "options": {
                        "regex": None,
                        "severity": {
                            "field": 1,
                            "transform": "str",
                        },
                        "facility": {
                            "fields": [
                                2,
                            ],
                        },
                        "message": {
                            "field": 3,
                        },
                    },
                },
                ("[2026-08-05T18:11:52Z INFO antrea-ovs]: Starting ovsdb-server", LogLevel.INFO,
                 "foo"), None),
            # No message field
            (
                "[2026-08-05T18:11:52Z INFO antrea-ovs]: Starting ovsdb-server",
                {
                    "severity": LogLevel.INFO,
                    "facility": "foo",
                    "options": {
                        "regex": re.compile(r"^\[\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ (\d+) ([^]]+)\]: (.*)"),  # noqa: E501 pylint: disable=line-too-long
                        "severity": {
                            "field": 1,
                            "transform": "str",
                        },
                        "facility": {
                            "fields": [
                                2,
                            ],
                        },
                    },
                },
                ("[2026-08-05T18:11:52Z INFO antrea-ovs]: Starting ovsdb-server", LogLevel.INFO,
                 "foo"), None),
            (
                [ThemeStr("Starting ovsdb-server", ThemeAttr("types", "generic"))],
                {
                    "severity": LogLevel.INFO,
                    "facility": "antrea-ovs",
                },
                ([ThemeStr("Starting ovsdb-server", ThemeAttr("types", "generic"))],
                 LogLevel.INFO, "antrea-ovs"), None),
        )

        for indata, kwargs, expected_result, expected_exception in testdata:
            try:
                facility, severity, message = fun(indata, **kwargs)
                if (message, severity, facility) != expected_result:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          input: {indata}\n" \
                              f"       facility: {facility}\n" \
                              f"       severity: {severity}\n" \
                              f"        message: {message}\n" \
                              f"       expected: {expected_result}"
                    result = False
            except Exception as e:  # pylint: disable=broad-except
                if expected_exception is not None:
                    if isinstance(e, expected_exception):
                        pass
                    else:
                        message = f"{fun.__name__}() did not yield expected result:\n" \
                                  f"          input:\n" \
                                  f"{indata}" \
                                  f"      exception: {type(e)}\n" \
                                  f"       expected: {expected_result}"
                        result = False
                else:
                    message = f"{fun.__name__}() did not yield expected result:\n" \
                              f"          input:\n" \
                              f"{indata}" \
                              f"      exception: {type(e)}\n" \
                              f"       expected: {expected_result}"
                    result = False

    return message, result


# pylint: disable-next=unused-argument
def test_init_logparser_configuration(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = logparsers.init_logparser_configuration

    if result:
        try:
            fun()
        except Exception as e:  # pylint: disable=broad-except
            message = f"{fun.__name__}() did not yield expected result:\n" \
                      f"      exception: {type(e)}\n"
            result = False

    return message, result


# pylint: disable-next=unused-argument
def test_parser_list(verbose: bool = False) -> tuple[str, bool]:
    message = ""
    result = True

    fun = logparsers.init_parser_list

    if result:
        try:
            fun()
        except Exception as e:  # pylint: disable=broad-except
            message = f"{fun.__name__}() did not yield expected result:\n" \
                      f"      exception: {type(e)}\n"
            result = False

    if result:
        try:
            fun(force_reinit=True)
        except Exception as e:  # pylint: disable=broad-except
            message = f"{fun.__name__}() did not yield expected result:\n" \
                      f"      exception: {type(e)}\n"
            result = False

    fun = logparsers.get_parser_list

    if result:
        try:
            tmp = fun()
            if not isinstance(tmp, set) or not tmp or len(tmp) <= 2:
                message = f"{fun.__name__}() did not yield expected result:\n" \
                          f"           type: {type(tmp)}\n" \
                          f"  expected type: {set}\n" \
                          f"            len: {len(tmp)}\n" \
                          f"       expected: > 2\n"
                result = False
        except Exception as e:  # pylint: disable=broad-except
            message = f"{fun.__name__}() did not yield expected result:\n" \
                      f"      exception: {type(e)}\n"
            result = False

    return message, result


tests: dict[tuple[str, ...], dict[str, Any]] = {
    ("import_validators",): {
        "callable": test_import_validators,
        "result": None,
    },
    ("month_to_numerical()",): {
        "callable": test_month_to_numerical,
        "result": None,
    },
    ("letter_to_severity",): {
        "callable": test_letter_to_severity,
        "result": None,
    },
    ("str_3letter_to_severity",): {
        "callable": test_str_3letter_to_severity,
        "result": None,
    },
    ("str_4letter_to_severity",): {
        "callable": test_str_4letter_to_severity,
        "result": None,
    },
    ("str_to_severity",): {
        "callable": test_str_to_severity,
        "result": None,
    },
    ("lvl_to_letter_severity",): {
        "callable": test_lvl_to_letter_severity,
        "result": None,
    },
    ("lvl_to_4letter_severity",): {
        "callable": test_lvl_to_4letter_severity,
        "result": None,
    },
    ("lvl_to_word_severity",): {
        "callable": test_lvl_to_word_severity,
        "result": None,
    },
    ("match_block_end",): {
        "callable": test_match_block_end,
        "result": None,
    },
    ("match_block_start",): {
        "callable": test_match_block_start,
        "result": None,
    },
    ("match_name",): {
        "callable": test_match_name,
        "result": None,
    },
    ("severity_to_string",): {
        "callable": test_severity_to_string,
        "result": None,
    },
    ("split_bracketed_severity",): {
        "callable": test_split_bracketed_severity,
        "result": None,
    },
    ("seconds_severity_facility",): {
        "callable": test_seconds_severity_facility,
        "result": None,
    },
    ("custom_override_severity",): {
        "callable": test_custom_override_severity,
        "result": None,
    },
    ("is_timestamp",): {
        "callable": test_is_timestamp,
        "result": None,
    },
    ("split_iso_timestamp",): {
        "callable": test_split_iso_timestamp,
        "result": None,
    },
    ("strip_iso_timestamp",): {
        "callable": test_strip_iso_timestamp,
        "result": None,
    },
    ("strip_iso_timestamp_with_tz",): {
        "callable": test_strip_iso_timestamp_with_tz,
        "result": None,
    },
    ("iptables",): {
        "callable": test_iptables,
        "result": None,
    },
    ("http",): {
        "callable": test_http,
        "result": None,
    },
    ("split_glog",): {
        "callable": test_split_glog,
        "result": None,
    },
    ("tab_separated",): {
        "callable": test_tab_separated,
        "result": None,
    },
    ("split_json_style",): {
        "callable": test_split_json_style,
        "result": None,
    },
    ("merge_message",): {
        "callable": test_merge_message,
        "result": None,
    },
    ("split_json_style_raw",): {
        "callable": test_split_json_style_raw,
        "result": None,
    },
    ("sysctl",): {
        "callable": test_sysctl,
        "result": None,
    },
    ("key_value",): {
        "callable": test_key_value,
        "result": None,
    },
    ("key_value_with_leading_message",): {
        "callable": test_key_value_with_leading_message,
        "result": None,
    },
    ("modinfo",): {
        "callable": test_modinfo,
        "result": None,
    },
    ("directory",): {
        "callable": test_directory,
        "result": None,
    },
    ("custom_splitter",): {
        "callable": test_custom_splitter,
        "result": None,
    },
    ("init_logparser_configuration",): {
        "callable": test_init_logparser_configuration,
        "result": None,
    },
    ("init_parser_list", "get_parser_list"): {
        "callable": test_parser_list,
        "result": None,
    },
}


def main() -> int:
    global real_import  # pylint: disable=global-statement
    real_import = builtins.__import__

    fail = 0
    success = 0
    verbose = False
    failed_testcases = []

    defaultthemefile = DEFAULT_THEME_FILE
    read_theme(defaultthemefile, defaultthemefile)
    init_ansithemeprint(themefile=defaultthemefile)

    # How many non-prepare testcases do we have?
    # pylint: disable-next=consider-using-dict-items
    testcount = sum(1 for i in tests if not deep_get(tests[i], DictPath("prepare"), False))

    for i, test in enumerate(tests):
        ansithemeprint([ANSIThemeStr(f"[{i:03}/{testcount - 1:03}]", "emphasis"),
                        ANSIThemeStr(f" {', '.join(test)}:", "default")])
        message, result = tests[test]["callable"](verbose=verbose)
        if not result:
            ansithemeprint([ANSIThemeStr("  FAIL", "error"),
                            ANSIThemeStr(f": {message}", "default")])
        else:
            if message:
                ansithemeprint([ANSIThemeStr("  WARN", "warning"),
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
