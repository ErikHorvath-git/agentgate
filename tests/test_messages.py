"""The request walker: what is scanned, under which scope and path, and what may be modified."""

from __future__ import annotations

from agentgate.messages import paths_in_tool_input, walk, walk_response

from .helpers import assistant, request, tool_result, tool_use, user


def by_path(doc: dict) -> dict:  # type: ignore[type-arg]
    segments, _info = walk(doc, 0)
    return {segment.path: segment for segment in segments}


def test_system_as_string_and_as_blocks() -> None:
    assert by_path(request(user("hi"), system="be brief"))["system"].scope == "system"
    blocks = by_path(
        request(user("hi"), system=[{"type": "text", "text": "a"}, {"type": "text", "text": "b"}])
    )
    assert blocks["system[1].text"].text == "b"
    assert blocks["system[1].text"].scope == "system"


def test_scopes_and_json_paths_of_message_content() -> None:
    doc = request(
        user("question"),
        assistant(
            {"type": "text", "text": "let me look"}, tool_use("toolu_1", "Read", file_path="/repo/a.txt")
        ),
        tool_result("toolu_1", [{"type": "text", "text": "file content"}]),
        {"role": "user", "content": "plain string content"},
        tools=[{"name": "Read", "description": "Reads a file", "input_schema": {"type": "object"}}],
    )
    segments = by_path(doc)
    assert segments["messages[0].content[0].text"].scope == "user_text"
    assert segments["messages[1].content[0].text"].scope == "assistant_text"
    assert segments["messages[1].content[1].input.file_path"].scope == "tool_use_input"
    assert segments["messages[2].content[0].content[0].text"].scope == "tool_result"
    assert segments["messages[3].content"].scope == "user_text"
    assert segments["tools[0].description"].scope == "tools"
    assert segments["$"].scope == "request"


def test_tool_results_know_the_files_their_call_named() -> None:
    doc = request(
        assistant(
            tool_use("toolu_1", "Read", file_path="/repo/.env"),
            tool_use("toolu_2", "Bash", command="cat config/a.pem | head"),
        ),
        {
            "role": "user",
            "content": [
                {"type": "tool_result", "tool_use_id": "toolu_1", "content": "A=1"},
                {
                    "type": "tool_result",
                    "tool_use_id": "toolu_2",
                    "content": [{"type": "text", "text": "pem"}],
                },
            ],
        },
    )
    segments = by_path(doc)
    assert segments["messages[1].content[0].content"].files == ("/repo/.env",)
    assert segments["messages[1].content[0].content"].tool == "Read"
    assert segments["messages[1].content[1].content[0].text"].files == ("config/a.pem",)


def test_paths_in_shell_commands() -> None:
    assert paths_in_tool_input({"command": "cat .env && grep -r key ./src > out.txt"}) == (
        ".env",
        "./src",
        "out.txt",
    )
    assert paths_in_tool_input({"command": 'echo "unbalanced'}) == ()
    assert paths_in_tool_input({"file_path": "/a/b.py"}) == ("/a/b.py",)
    assert paths_in_tool_input("not a dict") == ()


def test_thinking_is_scanned_but_immutable_and_redacted_thinking_is_skipped() -> None:
    doc = request(
        assistant(
            {"type": "thinking", "thinking": "the key is here", "signature": "c2lnbmF0dXJl"},
            {"type": "redacted_thinking", "data": "b3BhcXVl"},
            {"type": "text", "text": "done"},
        )
    )
    segments = by_path(doc)
    thinking = segments["messages[0].content[0].thinking"]
    assert thinking.kind == "thinking"
    assert thinking.mutable is False
    assert not any("content[1]" in path for path in segments)  # opaque: nothing to scan
    assert not any(segment.text == "c2lnbmF0dXJl" for segment in segments.values())  # signatures are not text


def test_images_and_documents_are_metadata_only() -> None:
    doc = request(
        {
            "role": "user",
            "content": [
                {
                    "type": "image",
                    "source": {"type": "base64", "media_type": "image/png", "data": "A" * 4000},
                },
                {
                    "type": "document",
                    "source": {"type": "base64", "media_type": "application/pdf", "data": "B" * 8000},
                    "title": "Q3 report",
                },
                {
                    "type": "document",
                    "source": {"type": "text", "media_type": "text/plain", "data": "plain text document"},
                },
            ],
        }
    )
    segments = by_path(doc)
    image = segments["messages[0].content[0]"]
    assert (image.scope, image.kind, image.mutable) == ("image", "meta", False)
    assert image.meta == {"media_type": "image/png", "source": "base64", "bytes": 3000, "url": ""}
    assert "AAAA" not in image.text  # the payload itself is never a segment
    assert segments["messages[0].content[1]"].meta["bytes"] == 6000
    assert segments["messages[0].content[1].title"].text == "Q3 report"
    # a text document is text, and can be scanned and redacted like any other
    assert segments["messages[0].content[2].source.data"].mutable is True


def test_writing_a_segment_changes_only_that_string() -> None:
    doc = request(
        assistant(tool_use("toolu_1", "Bash", command="echo SECRET")),
        tool_result("toolu_1", "SECRET"),
    )
    segments = by_path(doc)
    segments["messages[1].content[0].content"].write("[gone]")
    assert doc["messages"][1]["content"][0] == {
        "type": "tool_result",
        "tool_use_id": "toolu_1",
        "content": "[gone]",
    }
    assert doc["messages"][0]["content"][0]["id"] == "toolu_1"
    assert doc["messages"][0]["content"][0]["input"] == {"command": "echo SECRET"}


def test_unknown_block_types_are_still_scanned() -> None:
    doc = request(
        {"role": "user", "content": [{"type": "future_block", "payload": {"note": "hello"}, "id": "x1"}]}
    )
    segments = by_path(doc)
    assert segments["messages[0].content[0].payload.note"].text == "hello"
    assert not any(segment.text == "x1" for segment in segments.values())


def test_request_info_carries_no_content() -> None:
    _segments, info = walk(request(user("secret text"), tools=[{"name": "Read"}]), 321)
    assert (info.model, info.stream, info.messages, info.tools, info.bytes) == (
        "claude-test",
        True,
        1,
        1,
        321,
    )
    assert info.blocks == {"text": 1}


def test_response_segments_are_read_only() -> None:
    segments = walk_response([{"type": "text", "text": "answer"}, tool_use("toolu_9", "Bash", command="ls")])
    assert [(s.path, s.scope, s.mutable) for s in segments] == [
        ("response.content[0].text", "assistant_text", False),
        ("response.content[1].input.command", "tool_use_input", False),
    ]
