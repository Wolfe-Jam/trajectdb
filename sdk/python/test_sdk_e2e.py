"""Live End-to-End Integration Test: Python SDK <-> Compiled Rust TrajectDB Server."""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(__file__))
from trajectdb import ReplayCassettePlayer, TorchTrajectoryDataset, TrajectClient, TrajectHttpError


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def check_lost_reply_retry(port: int) -> None:
    """TRA-302: after a lost reply the SDK retries with the same Idempotency-Key, and the
    server replays the first result instead of inserting again."""
    import http.client
    import http.server
    import threading

    def forward(path, body, key=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        try:
            headers = {"Content-Type": "application/json"}
            if key:
                headers["Idempotency-Key"] = key
            conn.request("POST", path, body=body, headers=headers)
            res = conn.getresponse()
            return res.status, {k.lower(): v for k, v in res.getheaders()}, res.read()
        finally:
            conn.close()

    def sql(query):
        return json.dumps({"query": query}).encode()

    class Proxy(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            key = self.headers.get("Idempotency-Key")
            body = self.rfile.read(int(self.headers["Content-Length"]))
            status, headers, data = forward(self.path, body, key)
            self.server.seen.append((key, status, headers.get("x-idempotency-replayed")))
            if len(self.server.seen) == 1:
                # The write committed upstream; drop the reply so the SDK retries.
                self.close_connection = True
                return
            self.send_response(status)
            self.send_header("Content-Type", headers.get("content-type", "application/json"))
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    status, _, body = forward(
        "/api/v1/query", sql("CREATE TABLE delivery_log (id UInt64) ENGINE = MergeTree ORDER BY id")
    )
    assert status == 200, body
    with http.server.HTTPServer(("127.0.0.1", 0), Proxy) as proxy:
        proxy.seen = []
        thread = threading.Thread(target=proxy.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        retrying = TrajectClient(f"http://127.0.0.1:{proxy.server_port}")
        try:
            retrying.query("INSERT INTO delivery_log VALUES (7)")
        finally:
            retrying.close()
            proxy.shutdown()
            thread.join()
        seen = list(proxy.seen)
    assert len(seen) == 2 and seen[0][0] and seen[0][0] == seen[1][0], seen
    assert seen[0][1:] == (200, None) and seen[1][1:] == (200, "true"), seen
    status, _, body = forward("/api/v1/query", sql("SELECT count(*) AS n FROM delivery_log WHERE id = 7"))
    assert status == 200 and json.loads(body)["rows"][0]["n"] == 1, body
    print("Python SDK lost-reply retry was replayed once")


def main() -> None:
    bin_path = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "../../target/release/trajectdb")
    )
    if not os.path.exists(bin_path):
        bin_path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "../../target/debug/trajectdb")
        )
    assert os.path.exists(bin_path), f"trajectdb binary not found at {bin_path}"

    data_dir = tempfile.mkdtemp(prefix="trajectdb_py_e2e_")
    port = free_port()
    proc = subprocess.Popen(
        [bin_path, "serve", "--data", data_dir, "--bind", f"127.0.0.1:{port}", "--pii-redact"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    client = TrajectClient(f"http://127.0.0.1:{port}")
    try:
        for _ in range(50):
            try:
                if client.health().get("status") == "ok":
                    break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("TrajectDB server failed to become healthy")

        # 1. Decorated agent + tool + growing LLM history
        @client.trace_tool("search_docs")
        def search_docs(q: str) -> str:
            return f"Found docs for {q}"

        captured_trace_id = None

        @client.trace_agent("PyDemoAgent", experiment_id="py_exp_1")
        def run_agent(task: str) -> str:
            nonlocal captured_trace_id
            msgs = [
                {"role": "system", "content": "You are a helpful coding assistant. " * 20},
                {"role": "user", "content": task},
            ]
            with client.span("chat_1", kind="LLM", model="claude-4-sonnet", input_messages=msgs) as sp:
                captured_trace_id = sp["trace_id"]
                sp["input_tokens"] = 1000
                sp["output_tokens"] = 120
                sp["output_text"] = "Calling search_docs for rate limit handling"
            obs = search_docs("rate limit 429")
            msgs.append({"role": "assistant", "content": "Calling search_docs"})
            msgs.append({"role": "tool", "content": obs})
            with client.span("chat_2", kind="LLM", model="claude-4-sonnet", input_messages=msgs) as sp:
                sp["input_tokens"] = 1250
                sp["cache_read_tokens"] = 1000
                sp["output_tokens"] = 150
                sp["output_text"] = "Use exponential backoff with jitter."
            return "Use exponential backoff with jitter."

        out = run_agent("How should we handle 429 errors? Contact alice@example.com")
        assert "backoff" in out
        assert captured_trace_id is not None

        # 2. Log mutable eval score via LSM overlay
        client.log_score(
            captured_trace_id,
            "correctness",
            True,
            source="HUMAN",
            rationale="Accurate advice",
            experiment_id="py_exp_1",
            dataset_item_id="py_item_1",
        )

        # 3. Verify OTLP/HTTP JSON ingest
        otlp_res = client.ingest_otlp_json(
            {
                "resourceSpans": [
                    {
                        "resource": {
                            "attributes": [
                                {"key": "service.name", "value": {"stringValue": "OtlpAgent"}}
                            ]
                        },
                        "scopeSpans": [
                            {
                                "spans": [
                                    {
                                        "traceId": "0102030405060708090a0b0c0d0e0f10",
                                        "spanId": "1112131415161718",
                                        "name": "chat gpt-4o",
                                        "startTimeUnixNano": "1700000000000000000",
                                        "endTimeUnixNano": "1700000000500000000",
                                        "attributes": [
                                            {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                                            {"key": "gen_ai.request.model", "value": {"stringValue": "gpt-4o"}},
                                            {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "500"}},
                                            {"key": "gen_ai.usage.output_tokens", "value": {"intValue": "100"}},
                                        ],
                                    }
                                ]
                            }
                        ],
                    }
                ]
            }
        )
        assert otlp_res["acceptedSpans"] == 1

        client.flush()

        # 4. Query SQL + Tree + Prompt Cache + Replay + Dataset Promotion + Hybrid Search
        qres = client.query("SELECT trace_id, agent_name, span_count, cost_usd FROM traces")
        assert qres["row_count"] >= 2

        tree = client.trace_tree(captured_trace_id)
        assert tree["span_count"] == 4

        cache = client.prompt_cache_report(captured_trace_id)
        assert cache["turns_analyzed"] == 2
        assert cache["cache_bust_count"] == 0
        assert cache["overall_prefix_reuse_rate"] > 0.3

        plan = client.create_replay_plan(captured_trace_id, step=1)
        assert len(plan["reconstructed_messages"]) == 2
        # Verify PII was redacted in reconstructed prompt!
        assert "[REDACTED_EMAIL]" in plan["reconstructed_messages"][1]["content"]
        player = ReplayCassettePlayer(plan)
        assert "Found docs" in player.play_tool("search_docs")

        ds = client.promote_dataset("py_golden", [captured_trace_id], "E2E promoted")
        assert ds["version"] == 1 and ds["item_count"] == 1

        hits = client.hybrid_search("exponential backoff rate limit", limit=5)
        assert len(hits) >= 1

        # 5. Multimodal media upload/download + computer-use click + unified timeline + integrity scrub!
        shot = client.upload_media(
            captured_trace_id,
            b"PNG_PY_E2E_SCREENSHOT_BYTES",
            modality="SCREENSHOT",
            mime_type="image/png",
            asset_id="py_shot_1",
            caption="Dashboard screenshot",
        )
        assert client.download_media(shot["blob_hash"]) == b"PNG_PY_E2E_SCREENSHOT_BYTES"
        client.log_computer_action(
            {
                "action_id": "py_click_1",
                "trace_id": captured_trace_id,
                "action_type": "CLICK",
                "x": 320,
                "y": 180,
                "target_selector": "#deploy-btn",
                "before_media_id": "py_shot_1",
            }
        )
        timeline = client.trace_timeline(captured_trace_id)
        assert len(timeline) == 6, f"expected 4 spans + 1 shot + 1 click = 6, got {len(timeline)}"

        # 6. Voice AI session + turn waterfall + streaming PCM16 audio track + playable WAV slicing!
        client.log_voice_session(
            {
                "session_id": "py_call_1",
                "trace_id": captured_trace_id,
                "user_id": "py_user",
                "transport": "webrtc",
                "pipeline_arch": "CASCADED",
                "stt_provider": "deepgram-nova-3",
                "llm_model": "claude-4-sonnet",
                "tts_provider": "cartesia-sonic-2",
                "mos_score": 4.3,
            }
        )
        client.create_media_track(
            {
                "track_id": "py_audio_trk",
                "trace_id": captured_trace_id,
                "session_id": "py_call_1",
                "user_id": "py_user",
                "track_name": "agent_audio",
                "modality": "AUDIO",
                "codec": "pcm16",
                "sample_rate_hz": 16000,
                "channels": 1,
            }
        )
        # 500ms silence (0 stored bytes via SILENCE_DTX) + 500ms 440Hz tone
        import math, struct

        silence_pcm = b"\x00\x00" * 8000
        tone_pcm = b"".join(
            struct.pack("<h", int(12000 * math.sin(2.0 * math.pi * 440.0 * i / 16000.0)))
            for i in range(8000)
        )
        c0 = client.append_media_chunk("py_audio_trk", 0, 500, silence_pcm)
        c1 = client.append_media_chunk(
            "py_audio_trk", 500, 1000, tone_pcm, transcript="Your refund is processed."
        )
        assert c0["encoding"] == "SILENCE_DTX" and c0["stored_bytes"] == 0
        assert c1["encoding"] == "PCM16_DELTA_DTX" and c1["stored_bytes"] < len(tone_pcm)

        wav_slice = client.slice_audio_wav("py_audio_trk", 250, 750)
        assert wav_slice[:4] == b"RIFF" and wav_slice[8:12] == b"WAVE"
        assert len(wav_slice) == 44 + 16000  # exact 500ms at 16kHz mono PCM16!

        client.log_voice_turn(
            {
                "turn_id": "py_vt_1",
                "session_id": "py_call_1",
                "trace_id": captured_trace_id,
                "user_id": "py_user",
                "turn_index": 1,
                "speaker": "AGENT",
                "vad_eou_ms": 220.0,
                "stt_latency_ms": 140.0,
                "llm_ttft_ms": 380.0,
                "tts_ttfb_ms": 110.0,
                "spoken_text": "Your refund is processed.",
                "generated_text": "Your refund is processed.",
                "audio_track_id": "py_audio_trk",
                "audio_start_ms": 500,
                "audio_end_ms": 1000,
            }
        )
        vdiag = client.analyze_voice("py_call_1")
        assert vdiag["primary_bottleneck"] == "LLM_TTFT"
        assert abs(vdiag["p95_v2v_ms"] - 850.0) < 1.0

        msync = client.sync_multimodal(captured_trace_id, start_ms=0, end_ms=1000)
        assert msync["event_count"] >= 2

        # 7. v0.3 Streaming Arrow IPC, Streaming Zstd Parquet v2 to disk, Keyset TorchTrajectoryDataset,
        #    and safe span() non-masking of user exceptions!
        arrow_bytes = client.query_arrow(
            "SELECT trace_id, model, cost_usd FROM spans", as_pyarrow=False
        )
        assert isinstance(arrow_bytes, (bytes, bytearray)) and len(arrow_bytes) > 64

        pq_path = os.path.join(data_dir, "streamed_out.parquet")
        pq_sql = "SELECT trace_id, model, cost_usd FROM spans ORDER BY trace_id, span_id"
        expected = client.export_parquet(pq_sql)
        assert client.export_parquet(pq_sql, out_path=pq_path) == b""
        with open(pq_path, "rb") as f:
            assert f.read() == expected
        try:
            client.export_parquet("SELEC trace_id FROM spans", out_path=pq_path)
            raise AssertionError("invalid SQL unexpectedly succeeded")
        except TrajectHttpError as error:
            assert error.status == 400
        with open(pq_path, "rb") as f:
            assert f.read() == expected, "failed export damaged the previous file"
        try:
            import pyarrow.parquet as pq
        except ImportError:
            pass
        else:
            assert pq.read_table(pq_path).to_pylist() == client.query(pq_sql)["rows"]
            print("Parquet rows match the ordered SQL result")

        # Deterministic keyset pagination across spans (page_size=2)
        ds_iter = TorchTrajectoryDataset(
            client, "SELECT start_ns, span_id, trace_id, name FROM spans", page_size=2
        )
        items = list(ds_iter)
        assert len(items) >= 5, f"expected >= 5 spans from keyset dataset, got {len(items)}"
        assert len({(it["trace_id"], it["span_id"]) for it in items}) == len(items), "duplicate span key"

        # Verify span() NEVER masks application exceptions even if exporter fails!
        dead_client = TrajectClient("http://127.0.0.1:1", timeout=0.2, max_retries=0)
        try:
            with dead_client.span("failing_op"):
                raise ValueError("app_error_must_propagate")
        except ValueError as ve:
            assert "app_error_must_propagate" in str(ve)
        finally:
            dead_client.close()

        # Keep the getting-started span example executable through the public SDK.
        with client.span(
            "resolve_customer_issue",
            agent_name="billing-agent",
            kind="AGENT",
            attributes={"user_id": "user_8821", "conversation_id": "conv_501"},
        ) as root:
            demo_trace = root["trace_id"]
        demo = client.query(
            "SELECT attributes->'user_id' AS attr_user, "
            "attributes->'conversation_id' AS attr_conversation "
            f"FROM spans WHERE trace_id = '{demo_trace}'"
        )
        assert demo["rows"] == [{"attr_user": "user_8821", "attr_conversation": "conv_501"}], demo

        scrub = client.verify_integrity()
        assert scrub["healthy"] is True

        st = client.stats()
        assert st["pii_redactions_total"] >= 1
        assert st["merkle_dedup_savings_ratio"] > 1.0
        assert st["media_assets_count"] == 1
        assert st["computer_actions_count"] == 1
        assert st["voice_sessions_count"] == 1
        assert st["voice_turns_count"] == 1
        assert st["media_tracks_count"] == 1

        # 8. Media track ids with ':', '/' and '+' round-trip through the SDK's percent-encoded
        #    paths: create, append and WAV slice each address exactly their own track.
        special_ids = {"room:1": b"R1R1", "cam/1": b"C1C1", "a+b": b"ABAB"}
        for track_id, payload in special_ids.items():
            created = client.create_media_track(
                {"track_id": track_id, "modality": "AUDIO", "codec": "pcm16"}
            )
            assert created["track_id"] == track_id, created
            chunk = client.append_media_chunk(track_id, 0, 1000, payload)
            assert chunk["chunk_index"] == 0, (track_id, chunk)
        for track_id, payload in special_ids.items():
            wav = client.slice_audio_wav(track_id, 0, 1000)
            assert wav[:4] == b"RIFF" and wav[8:12] == b"WAVE", track_id
            assert wav[44:] == payload, (track_id, wav[44:])
        # Compressed codecs without WAV decoding must refuse WAV export instead of returning noise.
        client.create_media_track(
            {"track_id": "opus_reject", "modality": "AUDIO", "codec": "opus"}
        )
        client.append_media_chunk("opus_reject", 0, 1000, b"OggS")
        try:
            client.slice_audio_wav("opus_reject", 0, 1000)
        except Exception as exc:
            err_msg = str(exc)
            assert "400" in err_msg or "WAV export" in err_msg, (
                f"unexpected error for opus WAV slice: {exc!r}"
            )
        else:
            raise AssertionError(
                "opus WAV slice must fail instead of returning compressed bytes"
            )
        listed = client.query("SELECT track_id FROM media_tracks ORDER BY track_id")
        assert [r["track_id"] for r in listed["rows"]] == [
            "a+b",
            "cam/1",
            "opus_reject",
            "py_audio_trk",
            "room:1",
        ], listed

        # 9. Batch mode snapshots input_messages at span creation so later appends do not alter earlier spans
        batch_client = TrajectClient(
            f"http://127.0.0.1:{port}",
            batch_export=True,
            batch_flush_secs=60.0,
        )
        try:
            batch_trace_id = None
            batch_msgs = [
                {"role": "system", "content": "You are a helpful coding assistant."},
                {"role": "user", "content": "How should we handle retries?"},
            ]
            with batch_client.span(
                "batch_agent", kind="AGENT", agent_name="BatchDemoAgent"
            ) as root:
                batch_trace_id = root["trace_id"]
                with batch_client.span(
                    "chat_1",
                    kind="LLM",
                    model="claude-4-sonnet",
                    input_messages=batch_msgs,
                ) as sp:
                    sp["output_text"] = "Calling search_docs"
                batch_msgs.append({"role": "assistant", "content": "Calling search_docs"})
                batch_msgs.append({"role": "tool", "content": "Found retry docs"})
                with batch_client.span(
                    "chat_2",
                    kind="LLM",
                    model="claude-4-sonnet",
                    input_messages=batch_msgs,
                ) as sp:
                    sp["output_text"] = "Use exponential backoff."
            assert batch_client.batch_processor is not None
            batch_client.batch_processor.flush(5.0)
            batch_plan = batch_client.create_replay_plan(batch_trace_id, step=1)
            assert len(batch_plan["reconstructed_messages"]) == 2, (
                f"expected 2 reconstructed messages for chat_1, got {len(batch_plan['reconstructed_messages'])}"
            )
            batch_plan_2 = batch_client.create_replay_plan(batch_trace_id, step=2)
            assert len(batch_plan_2["reconstructed_messages"]) == 4, (
                f"expected 4 reconstructed messages for chat_2, got {len(batch_plan_2['reconstructed_messages'])}"
            )
        finally:
            batch_client.close(timeout=5.0)

        check_lost_reply_retry(port)
        print("Python E2E SDK v0.3 test PASSED! Stats:", json.dumps(st, indent=2))
    finally:
        client.close()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        shutil.rmtree(data_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
    import unittest
    import test_retry_and_batch_safety
    import test_trajectory_paging
    suite = unittest.TestSuite([
        unittest.defaultTestLoader.loadTestsFromModule(test_trajectory_paging),
        unittest.defaultTestLoader.loadTestsFromModule(test_retry_and_batch_safety),
    ])
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
        sys.exit(1)
