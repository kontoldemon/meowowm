from __future__ import annotations

import pytest

from cowriex.commands import Command, CommandAdapter
from cowriex.commands.base import (
    Awk,
    Sed,
    Tr,
    commands as registry,
)
from cowriex.vfs import VirtualFileSystem


def make_fs() -> VirtualFileSystem:
    fs = VirtualFileSystem()
    fs.mkdir("/etc")
    fs.mkfile("/data.txt", b"a\nb\nc\nd\n")
    fs.mkfile("/etc/issue.net", b"Custom Issue\n")
    return fs


def test_command_base_fallbacks() -> None:
    class LegacyProto:
        def __init__(self) -> None:
            self.chunks: list[bytes] = []

        def write(self, data: bytes) -> None:
            self.chunks.append(data)

    proto = LegacyProto()
    command = Command(proto)
    command.write("hello")
    command.writeBytes(b"world")
    command.errorWrite("bad")
    command.errorWrite(b"bytes")
    command.start()
    command.handle_CTRL_C()
    assert b"hello" in proto.chunks
    assert b"world" in proto.chunks
    assert b"bad" in proto.chunks
    assert b"bytes" in proto.chunks
    assert b"^C\n" in proto.chunks
    assert repr(command) == "<Command>"

    adapter = CommandAdapter()
    adapter.write_stderr("stderr")
    assert adapter.flush() == "stderr"
    assert adapter.run("") == ""
    with pytest.raises(KeyError):
        adapter.run("definitely-not-a-command")
    adapter._dispatch_line(b"")
    adapter._dispatch_line(" ")
    adapter._dispatch_line("definitely-not-a-command")
    assert "command not found" in adapter.flush()
    adapter._dispatch_line(b"whoami")
    assert adapter.flush() == "root\n"


def test_cat_ls_issue_fallbacks() -> None:
    adapter = CommandAdapter(fs=VirtualFileSystem())
    assert "No such file" in adapter.run("cat /missing")

    class BrokenFs:
        def resolve_path(self, path: str, cwd: str) -> str:
            return "/"

        def listdir(self, path: str) -> list[str]:
            raise RuntimeError("boom")

    broken = CommandAdapter(fs=BrokenFs())
    assert broken.run("ls") == "ls: boom\n"

    fallback = CommandAdapter(fs=VirtualFileSystem())
    assert fallback.run("issue.net") == "ACME Production Server v01\n"

    with_issue = CommandAdapter(fs=make_fs())
    assert with_issue.run("issue.net") == "Custom Issue\n"


def test_grep_option_branches() -> None:
    adapter = CommandAdapter(stdin="alpha\nbeta\n-gamma\n")
    assert adapter.run("grep --line-number beta") == "2:beta\n"
    assert adapter.run("grep --color=never beta") == "beta\n"
    assert adapter.run("grep -nE beta") == "2:beta\n"
    assert adapter.run("grep --") == ""
    assert adapter.run("grep [") == ""
    assert adapter.run("grep -- -gamma") == "-gamma\n"


def test_cut_parsing_and_fields() -> None:
    assert Tr._expand_set("a-c") == "abc"
    adapter = CommandAdapter(stdin="a:b:c\n")
    assert adapter.run("cut --delimiter : --fields 1,3") == "a:c\n"
    assert adapter.run("cut -d : -f 2") == "b\n"
    assert adapter.run("cut -d: -f1,3") == "a:c\n"
    assert adapter.run("cut --unknown -d: -f 2") == "b\n"
    assert adapter.run("cut -d:") == ""
    from cowriex.commands.base import Cut

    assert Cut._parse_fields("1,,3") == [1, 3]
    assert Cut._parse_fields("a-b,2-3,x,4-") == [2, 3, 4]


def test_wc_all_branches() -> None:
    adapter = CommandAdapter(stdin="a b\nc\n", fs=make_fs())
    assert adapter.run("wc") == "2 3 6\n"
    assert adapter.run("wc -w") == "3\n"
    assert adapter.run("wc --bytes") == "6\n"
    assert adapter.run("wc -lc") == "2 6\n"
    assert adapter.run("wc --lines") == "2\n"

    empty = CommandAdapter(stdin="", fs=make_fs())
    assert empty.run("wc -x") == ""
    assert empty.run("wc -l /data.txt") == "4 /data.txt\n"
    assert "No such file" in empty.run("wc /missing")


def test_tr_all_branches() -> None:
    assert Tr._expand_set("[:lower:]") == "abcdefghijklmnopqrstuvwxyz"
    assert Tr._expand_set("[:unknown:]") == ""
    assert Tr._expand_set("[") == "["
    assert Tr._expand_set(r"\t") == "\t"

    def run(command: str, stdin: str = "aabbcc\n") -> str:
        return CommandAdapter(stdin=stdin).run(command)

    assert run("tr -d a") == "bbcc\n"
    assert run("tr --delete b") == "aacc\n"
    assert run("tr -s a") == "abbcc\n"
    assert run("tr --squeeze-repeats a") == "abbcc\n"
    assert run("tr -ds a b") == "bcc\n"
    assert run("tr abc X") == "XXXXXX\n"
    assert run("tr a") == ""
    assert run("tr") == ""


def test_sed_branches() -> None:
    def run(command: str, stdin: str = "aaa\n") -> str:
        return CommandAdapter(stdin=stdin).run(command)

    assert run("sed s/a/b/") == "baa\n"
    assert run("sed s/a/x/g") == "xxx\n"
    assert run("sed s/A/x/i") == "xaa\n"
    assert run("sed s/A/x/gi") == "xxx\n"
    assert run("sed -n s/a/b/") == ""
    assert run("sed notanexpression") == ""
    adapter = CommandAdapter(stdin="aaa\n")
    Sed(adapter, "s/[/x/").call()
    assert adapter.flush() == ""
    Sed(adapter, r"s/a/\9/").call()
    assert adapter.flush() == ""


def test_sort_branches() -> None:
    adapter = CommandAdapter(stdin="10\n2\nabc\n5\n")
    assert adapter.run("sort -n") == "abc\n2\n5\n10\n"
    assert adapter.run("sort --numeric-sort") == "abc\n2\n5\n10\n"
    assert adapter.run("sort -r") == "abc\n5\n2\n10\n"
    assert adapter.run("sort --reverse") == "abc\n5\n2\n10\n"

    words = CommandAdapter(stdin="B\na\nC\n")
    assert words.run("sort -rf") == "C\nB\na\n"

    folded = CommandAdapter(stdin="b\nB\na\n")
    assert folded.run("sort -f") == "a\nb\nB\n"
    assert folded.run("sort --ignore-case") == "a\nb\nB\n"
    assert folded.run("sort -u") == "B\na\nb\n"
    assert folded.run("sort --unique") == "B\na\nb\n"


def test_uniq_branches() -> None:
    adapter = CommandAdapter(stdin="a\na\nb\nc\nc\nc\n")
    assert adapter.run("uniq") == "a\nb\nc\n"
    assert adapter.run("uniq -c") == "2 a\n1 b\n3 c\n"
    assert adapter.run("uniq --count") == "2 a\n1 b\n3 c\n"
    assert adapter.run("uniq -d") == "a\nc\n"
    assert adapter.run("uniq --repeated") == "a\nc\n"
    assert adapter.run("uniq -u") == "b\n"
    assert adapter.run("uniq --unique") == "b\n"
    assert adapter.run("uniq -cd") == "2 a\n3 c\n"


def test_awk_matching_and_execution() -> None:
    adapter = CommandAdapter(stdin="a,b,c\n", fs=make_fs())
    assert adapter.run("awk -F , '{print $2}'") == "b\n"
    assert adapter.run("awk --field-separator , '{print $1,$NF}'") == "a c\n"
    assert adapter.run("awk -F, '{print $3}'") == "c\n"

    spaced = CommandAdapter(stdin="alice 10\nbob 20\ncarol 30\n")
    assert spaced.run("awk '$2 > 15 {print $1}'") == "bob\ncarol\n"
    assert spaced.run("awk '$2 > 15 && $1 ~ /b/ {print $1}'") == "bob\n"
    assert spaced.run("awk '$1 == \"carol\" {print $2}'") == "30\n"
    assert spaced.run("awk '{print $1, NF, $NF}'") == "alice 2 10\nbob 2 20\ncarol 2 30\n"
    assert spaced.run("awk 'bogus' {print $1}") == ""
    assert spaced.run("awk") == ""

    m = Awk._matches
    assert m("", "alice 10", ["alice", "10"]) is True
    assert m("$2 == 10", "alice 10", ["alice", "10"]) is True
    assert m("$2 != 10", "alice 10", ["alice", "10"]) is False
    assert m("$2 < 20", "alice 10", ["alice", "10"]) is True
    assert m("$2 <= 10", "alice 10", ["alice", "10"]) is True
    assert m("$2 >= 20", "alice 10", ["alice", "10"]) is False
    assert m("$1 > alice", "bob 10", ["bob", "10"]) is True
    assert m("$2 < 20", "alice 10", ["alice", "10"]) is True
    assert m("!$2 == 20", "alice 10", ["alice", "10"]) is True
    assert m("/alice/", "alice 10", ["alice", "10"]) is True
    assert m("/[/", "alice 10", ["alice", "10"]) is False
    assert m("$1 ~ /al/", "alice 10", ["alice", "10"]) is True
    assert m("$1 !~ /zz/", "alice 10", ["alice", "10"]) is True
    assert m("$1 ~ /zz/", "alice 10", ["alice", "10"]) is False
    assert m("$1 ~ al", "alice 10", ["alice", "10"]) is False
    assert m("$1 ~ /[/", "alice 10", ["alice", "10"]) is False
    assert m("$1 == \"alice\" || $2 == \"99\"", "alice 10", ["alice", "10"]) is True
    assert m("$1 == \"alice\" && $2 == \"99\"", "alice 10", ["alice", "10"]) is False
    assert m("$5 == \"x\"", "alice 10", ["alice", "10"]) is False
    assert m("$0 ~ /lice/", "alice 10", ["alice", "10"]) is True
    assert m("$NF == \"10\"", "alice 10", ["alice", "10"]) is True
    assert m("NF == 2", "alice 10", ["alice", "10"]) is False
    assert m("bogus", "alice 10", ["alice", "10"]) is False
    assert m("$1 == \"x\"", "", []) is False

    split = Awk._split_condition
    assert split(r'$1 == "a||b" || $2 == /x&&y/ && $3 == c', "||") == [
        '$1 == "a||b"',
        "$2 == /x&&y/ && $3 == c",
    ]
    assert split(r'a\||b||c', "||") == [r"a\||b", "c"]
    assert split("$1 && $2 && $3", "&&") == ["$1", "$2", "$3"]
    assert split("$2 == /x&&y/ && $3 == c", "&&") == ["$2 == /x&&y/", "$3 == c"]

    field = Awk._field
    assert field("$0", "full line", ["full", "line"]) == "full line"
    assert field("$NF", "full line", ["full", "line"]) == "line"
    assert field("$NF", "x", []) == ""
    assert field("NF", "full line", ["full", "line"]) == "2"
    assert field("$2", "full line", ["full", "line"]) == "line"
    assert field("$9", "full line", ["full", "line"]) == ""
    assert field('"literal"', "x", ["x"]) == "literal"
    assert field("bare", "x", ["x"]) == "bare"


def test_exec_commands_and_issue_fallback() -> None:
    adapter = CommandAdapter(fs=make_fs())
    assert adapter.run("python3 -c whoami") == "root\n"
    assert adapter.run("python -c print(1)") == "OK\n"
    assert adapter.run("perl -e whoami") == "root\n"
    assert adapter.run("perl") == ""
    assert adapter.run("php -r echo") == "OK\n"
    assert adapter.run("php") == ""


def test_head_all_branches() -> None:
    adapter = CommandAdapter(stdin="1\n2\n3\n4\n5\n", fs=make_fs())
    assert adapter.run("head -n abc") == "1\n2\n3\n4\n5\n"
    assert adapter.run("head -n2") == "1\n2\n"
    assert adapter.run("head -nxyz") == "1\n2\n3\n4\n5\n"
    assert adapter.run("head --lines=3") == "1\n2\n3\n"
    assert adapter.run("head --lines=zzz") == "1\n2\n3\n4\n5\n"
    assert adapter.run("head -q") == "1\n2\n3\n4\n5\n"
    empty = CommandAdapter(stdin="", fs=make_fs())
    assert empty.run("head /data.txt") == "a\nb\nc\nd\n"
    assert empty.run("head /missing") == "head: cannot open '/missing' for reading: No such file or directory\n"
    assert empty.run("head -n 2") == "head: cannot open for reading: No such file or directory\n"


def test_tail_all_branches() -> None:
    adapter = CommandAdapter(stdin="1\n2\n3\n4\n5\n", fs=make_fs())
    assert adapter.run("tail -n 2") == "4\n5\n"
    assert adapter.run("tail -n2") == "4\n5\n"
    assert adapter.run("tail --lines=3") == "3\n4\n5\n"
    assert adapter.run("tail -q") == "1\n2\n3\n4\n5\n"
    assert adapter.run("tail -n +3") == "3\n4\n5\n"
    assert adapter.run("tail -n abc") == "1\n2\n3\n4\n5\n"
    assert adapter.run("tail -n -2") == "4\n5\n"
    empty = CommandAdapter(stdin="", fs=make_fs())
    assert empty.run("tail -n 2 /data.txt") == "c\nd\n"
    assert empty.run("tail /missing") == "tail: cannot open '/missing' for reading: No such file or directory\n"
    assert empty.run("tail -n 2") == "tail: cannot open for reading: No such file or directory\n"


def test_registry_includes_head_and_tail() -> None:
    assert "head" in registry
    assert "tail" in registry
    assert "awk" in registry
