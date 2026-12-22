"""HTTP 服务层的两个「一行修」+ 一个内存护栏，钉住路由器上实测过的三个数字。

三处改动都来自 OpenWrt 路由器（2 核 Celeron N2840 / 2GB，前面挂 nginx）上的实测：

  - Handler.disable_nagle_algorithm：响应头（end_headers）和响应体是两次独立
    write，服务端 Nagle 碰上客户端 delayed ACK 让每个小响应白付 ~40ms（真机
    keep-alive 连续小响应中位数 50.0ms -> 1.41ms；面板几乎所有 <64KB 的 JSON
    都中招）。
  - GatewayServer.request_queue_size：stdlib 默认 backlog=5，突发并发下内核来
    不及 accept 的 SYN 被丢弃、客户端按 1s 粒度重传（真机 64 并发突发 43/64
    卡 >=1s；backlog=128 后 0/64）。
  - MAX_PAYLOAD_BYTES 默认 50MB -> 16MB：读 body 发生在 chat 信号量 acquire
    之前、线程数又无上限，50MB body 单请求峰值 ~160MB，而路由器可用内存只有
    ~480MB。

断言分两层：类属性是「声明」，行为断言（真实 socket 上读 TCP_NODELAY、实例化
时监听套接字 listen() 的实参）才是「声明真的生效」。最后一组用桩证明超限 body
在 Content-Length 检查处就被拒、一个字节都不读，413 与断开（close）两条路径都
一并走到——这正是 50MB 默认值时 OOM 的那条路。

Run with: python tests/_test_http_limits.py
No network, no credentials: only loopback sockets on ephemeral ports.
"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock as mock
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

# 导入 wb_proxy 前先把可写目录指到临时区：模块级虽不落盘，但保持一致，避免任何
# 意外路径写进仓库（与 _test_anthropic_http.py 同一套做法）。
_WORK = tempfile.mkdtemp(prefix="http-limits-")
os.environ.setdefault("WB_PROXY_USAGE_DIR", os.path.join(_WORK, "usage"))
os.environ.setdefault("HOME", _WORK)
os.environ.setdefault("USERPROFILE", _WORK)

import wb_proxy as P  # noqa: E402  (needs sys.path/env set above)


class CountingReader(object):
    """rfile 桩：记下每个 read/readline 调用与被读走的字节数。

    计数就是证据——超限 body 若被读走哪怕一个字节，bytes_read/read_calls 都会
    变，断言随即失败。
    """

    def __init__(self, data=b""):
        self.data = data
        self.read_calls = 0
        self.readline_calls = 0
        self.bytes_read = 0

    def read(self, n=-1):
        self.read_calls += 1
        if n is None or n < 0:
            chunk, self.data = self.data, b""
        else:
            chunk, self.data = self.data[:n], self.data[n:]
        self.bytes_read += len(chunk)
        return chunk

    def readline(self, n=-1):
        self.readline_calls += 1
        idx = self.data.find(b"\n")
        if idx < 0:
            chunk, rest = self.data, b""
        else:
            chunk, rest = self.data[:idx + 1], self.data[idx + 1:]
        if n is not None and n >= 0 and len(chunk) > n:
            rest, chunk = chunk[n:] + rest, chunk[:n]
        self.data = rest
        self.bytes_read += len(chunk)
        return chunk


def make_handler(headers, rfile=None, path="/v1/chat/completions"):
    """造一个只带 _read_payload 需要的最小状态的 Handler 实例。

    不走 __init__（那会要求一个真实 socket 并立刻开始跑请求循环），用 __new__
    直接给属性，桩上只覆盖本用例要观察的那条路径。
    """
    handler = P.Handler.__new__(P.Handler)
    handler.headers = headers
    handler.rfile = rfile if rfile is not None else CountingReader()
    handler._body_consumed = False
    handler.path = path
    return handler


class NagleFlagTests(unittest.TestCase):
    """keep-alive 上每个小响应白付 40~50ms 的根修。"""

    def test_the_flag_is_on_the_handler(self):
        self.assertIs(P.Handler.disable_nagle_algorithm, True,
                      "Handler must disable Nagle; without it every small "
                      "keep-alive response pays the delayed-ACK penalty")

    def test_a_real_connection_gets_tcp_nodelay(self):
        """行为级：accept 之后的连接上 TCP_NODELAY 真的被置位。

        只看类属性会放过「属性写了但没人用」的情况；socketserver 的
        StreamRequestHandler.setup() 是把它变成 setsockopt 的那一步，这里用
        真实 socket 把整条链走一遍。
        """
        class Probe(P.Handler):
            seen = []
            done = threading.Event()

            def setup(self):
                super().setup()
                self.__class__.seen.append(
                    self.connection.getsockopt(socket.IPPROTO_TCP,
                                               socket.TCP_NODELAY))
                self.__class__.done.set()

            def handle(self):
                # 不跑请求循环：本用例只关心连接建立时的套接字选项。
                pass

        server = P.GatewayServer(("127.0.0.1", 0), Probe)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = socket.create_connection(server.server_address, timeout=5)
            try:
                self.assertTrue(Probe.done.wait(5),
                                "the server never set up the connection")
            finally:
                client.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        self.assertEqual(Probe.seen, [1],
                         "TCP_NODELAY is not set on the accepted connection")


class BacklogTests(unittest.TestCase):
    """并发突发的 1 秒停顿：backlog 必须远高于 stdlib 默认的 5。"""

    def test_the_service_class_raises_the_backlog(self):
        self.assertEqual(P.GatewayServer.request_queue_size, 128)
        self.assertTrue(issubclass(P.GatewayServer, ThreadingHTTPServer))

    def test_the_listening_socket_is_listened_with_the_new_backlog(self):
        """行为级：listen() 是构造时调的，这里拦住它读实参。

        这是「类属性必须在实例化前设」那个坑的直接证明：把 request_queue_size
        从类属性改成实例属性赋值，listen 就会用回默认的 5，本用例立刻红。
        """
        seen = []
        real_listen = socket.socket.listen

        def spy(self, backlog=-1):
            seen.append(backlog)
            return real_listen(self, backlog)

        with mock.patch.object(socket.socket, "listen", spy):
            server = P.GatewayServer(("127.0.0.1", 0), P.Handler)
        try:
            self.assertEqual(seen, [P.GatewayServer.request_queue_size],
                             "listen() did not use request_queue_size=%d"
                             % P.GatewayServer.request_queue_size)
            self.assertLess(ThreadingHTTPServer.request_queue_size,
                            P.GatewayServer.request_queue_size,
                            "the stdlib default is no longer the small value "
                            "this subclass exists to replace")
        finally:
            server.server_close()

    def test_the_service_starts_that_class(self):
        """钉住接线：_serve_forever 必须实例化 GatewayServer。

        没有这条，上面两条可以全绿而线上仍然跑着默认 backlog 的
        ThreadingHTTPServer。源码文本断言与 _test_release_engineering.py 的
        做法一致（那类接线没有便宜的运行期入口）。
        """
        with open(os.path.join(ROOT, "wb_proxy.py"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn("server = GatewayServer((args.host, args.port), Handler)",
                      src,
                      "_serve_forever no longer starts GatewayServer, so the "
                      "backlog fix is not on the serving path")


class PayloadCapTests(unittest.TestCase):
    """50MB body 单请求峰值 ~160MB 对 ~480MB 可用内存的护栏。"""

    def test_the_default_cap_is_the_new_value(self):
        self.assertEqual(P.MAX_PAYLOAD_BYTES, 16 * 1024 * 1024,
                         "the default body cap must stay at the tightened "
                         "16MB; 50MB allowed a single request to peak at "
                         "~160MB on a ~480MB router")

    def test_an_over_limit_body_is_never_read(self):
        """行为级：Content-Length 超限在解析前就被拒，rfile 一个字节没动。

        旧默认值 50MB 正是「读完再 parse」的那条路；这里用声明 50MB 的请求
        复现当时的形状，桩上的计数证明它现在连读都不读。
        """
        for declared in (50 * 1024 * 1024, P.MAX_PAYLOAD_BYTES + 1):
            with self.subTest(content_length=declared):
                reader = CountingReader()
                handler = make_handler(
                    {"Content-Length": str(declared)}, rfile=reader)
                with self.assertRaises(P.BodyTooLarge) as raised:
                    handler._read_payload()
                self.assertEqual(raised.exception.length, declared)
                self.assertEqual(reader.read_calls, 0)
                self.assertEqual(reader.bytes_read, 0)

    def test_the_413_reply_path_still_answers(self):
        """超限 -> _payload_or_error 走 413（而不是抛穿线程）。"""
        calls = []
        handler = make_handler({"Content-Length": str(50 * 1024 * 1024)})
        handler._error = lambda code, message, err_type="server_error": \
            calls.append((code, message, err_type))
        result = handler._payload_or_error()
        self.assertIsNone(result)
        self.assertEqual(len(calls), 1)
        code, message, err_type = calls[0]
        self.assertEqual(code, 413)
        self.assertEqual(err_type, "invalid_request_error")
        self.assertIn(str(P.MAX_PAYLOAD_BYTES), message)

    def test_an_over_limit_body_closes_instead_of_draining(self):
        """断开路径：_error 的 drain 对超限 body 只置 close_connection。

        读它要等到客户端把 50MB 发完，而回包早已发出——旧行为会一直阻塞在
        drain 上；这里证明超限时走的是断开而不是读。
        """
        reader = CountingReader()
        handler = make_handler({"Content-Length": str(50 * 1024 * 1024)},
                               rfile=reader)
        handler.close_connection = False
        handler._discard_body()
        self.assertTrue(handler.close_connection)
        self.assertEqual(reader.read_calls, 0)

    def test_a_body_within_the_cap_still_parses(self):
        """反方向护栏：收紧默认值不能把正常请求一并挡掉。"""
        body = b'{"model": "x", "messages": []}'
        reader = CountingReader(body)
        handler = make_handler({"Content-Length": str(len(body))}, rfile=reader)
        payload = handler._read_payload()
        self.assertEqual(payload, {"model": "x", "messages": []})
        self.assertTrue(handler._body_consumed)
        self.assertEqual(reader.bytes_read, len(body))

    def test_the_env_override_still_raises_the_cap(self):
        """WB_MAX_PAYLOAD_BYTES 仍是逃生口：注释里的权衡必须真的成立。

        模块常量在导入时求值，所以只能起子进程换环境变量验证。
        """
        env = dict(os.environ)
        env["WB_MAX_PAYLOAD_BYTES"] = str(32 * 1024 * 1024)
        env["PYTHONPATH"] = ROOT
        done = subprocess.run(
            [sys.executable, "-c",
             "import wb_proxy; print(wb_proxy.MAX_PAYLOAD_BYTES)"],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        self.assertEqual(done.stdout.strip(), str(32 * 1024 * 1024))


class BudgetSpyReader(CountingReader):
    """CountingReader that also notes how much body budget is held at each read."""

    def __init__(self, data, budget):
        super(BudgetSpyReader, self).__init__(data)
        self.budget = budget
        self.seen = []

    def read(self, n=-1):
        self.seen.append(self.budget.used)
        return super(BudgetSpyReader, self).read(n)

    def readline(self, n=-1):
        self.seen.append(self.budget.used)
        return super(BudgetSpyReader, self).readline(n)


def _wait_for(predicate, timeout=5.0):
    """Poll until predicate() is true; returns whether it became true."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return bool(predicate())


class BodyBudgetTests(unittest.TestCase):
    """WB_BODY_MEMORY_BUDGET_MB：读 body 时从一份共享预算里按字节预留。

    MAX_PAYLOAD_BYTES 只限单个请求，并发的大 body 合起来仍能耗尽内存。预算默认
    关闭；开启后只在读取与解析期间占用，结束即归还，等不到就 503 并断开，一个
    字节都不读。等待时间沿用 WB_CHAT_SLOT_WAIT，这里压到 0.05 秒。
    """

    def setUp(self):
        saved = P._body_budget
        self.addCleanup(setattr, P, "_body_budget", saved)
        self.default_limit = saved.limit
        patcher = mock.patch.object(P, "CHAT_SLOT_WAIT_SECONDS", 0.05)
        patcher.start()
        self.addCleanup(patcher.stop)

    def use(self, limit):
        budget = P.BodyMemoryBudget(limit)
        P._body_budget = budget
        return budget

    @unittest.skipIf(os.environ.get("WB_BODY_MEMORY_BUDGET_MB"),
                     "WB_BODY_MEMORY_BUDGET_MB is set in this environment")
    def test_the_budget_is_off_by_default(self):
        self.assertEqual(P.BODY_MEMORY_BUDGET_BYTES, 0)
        self.assertEqual(self.default_limit, 0)
        self.assertEqual(P.BodyMemoryBudget(0).take(50 * 1024 * 1024, 0), 0)

    def test_a_full_budget_refuses_without_reading(self):
        budget = self.use(1024)
        self.assertEqual(budget.take(1024, 0), 1024)
        body = b'{"model": "x"}'
        reader = CountingReader(body)
        handler = make_handler({"Content-Length": str(len(body))}, rfile=reader)
        with self.assertRaises(P.BodyBudgetBusy) as raised:
            handler._read_payload()
        self.assertEqual(raised.exception.length, len(body))
        self.assertEqual(reader.read_calls, 0)
        self.assertFalse(handler._body_consumed)
        budget.give(1024)
        self.assertEqual(handler._read_payload(), {"model": "x"})
        self.assertEqual(budget.used, 0)

    def test_an_over_limit_body_is_refused_before_queueing(self):
        """413 by Content-Length still comes first, even with the budget full."""
        budget = self.use(1024)
        budget.take(1024, 0)
        handler = make_handler({"Content-Length": str(P.MAX_PAYLOAD_BYTES + 1)})
        with self.assertRaises(P.BodyTooLarge):
            handler._read_payload()

    def test_the_declared_length_is_held_while_reading(self):
        budget = self.use(1 << 20)
        body = b'{"model": "x", "messages": []}'
        reader = BudgetSpyReader(body, budget)
        handler = make_handler({"Content-Length": str(len(body))}, rfile=reader)
        self.assertEqual(handler._read_payload(), {"model": "x", "messages": []})
        self.assertEqual(reader.seen, [len(body)])
        self.assertEqual(budget.used, 0)

    def test_a_chunked_body_holds_the_cap(self):
        """A chunked body has no length up front, so the whole cap is held."""
        body = b'{"a": 1}'
        wire = b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body)
        for limit, held in ((1 << 20, 4096), (1024, 1024)):
            with self.subTest(limit=limit):
                budget = self.use(limit)
                reader = BudgetSpyReader(wire, budget)
                handler = make_handler({"Transfer-Encoding": "chunked"},
                                       rfile=reader)
                self.assertEqual(handler._read_payload(max_bytes=4096), {"a": 1})
                self.assertTrue(reader.seen)
                self.assertEqual(set(reader.seen), {held})
                self.assertEqual(budget.used, 0)

    def test_the_budget_is_returned_on_every_exit(self):
        budget = self.use(1 << 20)
        cases = [
            ("bad JSON", {"Content-Length": "3"}, b"{x}", {}, P.BadJSON),
            ("bad chunked JSON", {"Transfer-Encoding": "chunked"},
             b"3\r\n{x}\r\n0\r\n\r\n", {}, P.BadJSON),
            ("chunked over the cap", {"Transfer-Encoding": "chunked"},
             b'8\r\n{"a": 1}\r\n0\r\n\r\n', {"max_bytes": 4}, P.BodyTooLarge),
        ]
        for label, headers, wire, kwargs, exc in cases:
            with self.subTest(label):
                handler = make_handler(headers, rfile=CountingReader(wire))
                with self.assertRaises(exc):
                    handler._read_payload(**kwargs)
                self.assertEqual(budget.used, 0)

    def test_a_body_larger_than_the_budget_runs_alone(self):
        budget = self.use(16)
        body = b'{"model": "a-longer-model-name"}'
        self.assertGreater(len(body), 16)
        reader = BudgetSpyReader(body, budget)
        handler = make_handler({"Content-Length": str(len(body))}, rfile=reader)
        self.assertEqual(handler._read_payload(), {"model": "a-longer-model-name"})
        self.assertEqual(reader.seen, [16])
        self.assertEqual(budget.used, 0)

    def test_waiters_are_served_in_arrival_order(self):
        """A small body that arrives later does not overtake a waiting large one."""
        budget = self.use(100)
        self.assertEqual(budget.take(60, 0), 60)
        order = []

        def waiter(name, nbytes):
            order.append((name, budget.take(nbytes, 5)))

        big = threading.Thread(target=waiter, args=("big", 80))
        big.start()
        self.assertTrue(_wait_for(lambda: len(budget._waiting) == 1))
        # 40 would fit beside the 60 already held, but the big body is first.
        small = threading.Thread(target=waiter, args=("small", 40))
        small.start()
        self.assertTrue(_wait_for(lambda: len(budget._waiting) == 2))
        time.sleep(0.05)
        self.assertEqual(order, [], "the small body jumped the queue")
        budget.give(60)
        self.assertTrue(_wait_for(lambda: order == [("big", 80)]), order)
        time.sleep(0.05)
        self.assertEqual(order, [("big", 80)])
        budget.give(80)
        big.join(5)
        small.join(5)
        self.assertEqual(order, [("big", 80), ("small", 40)])
        budget.give(40)
        self.assertEqual(budget.used, 0)
        self.assertEqual(len(budget._waiting), 0)

    def test_a_release_wakes_a_waiter(self):
        budget = self.use(10)
        budget.take(10, 0)
        got = []
        thread = threading.Thread(target=lambda: got.append(budget.take(4, 5)))
        thread.start()
        self.assertTrue(_wait_for(lambda: len(budget._waiting) == 1))
        budget.give(10)
        thread.join(5)
        self.assertEqual(got, [4])

    def test_a_waiter_gives_up_after_the_wait(self):
        budget = self.use(10)
        budget.take(10, 0)
        started = time.monotonic()
        self.assertIsNone(budget.take(5, 0.05))
        self.assertGreaterEqual(time.monotonic() - started, 0.04)
        self.assertEqual(len(budget._waiting), 0)
        budget.give(10)
        self.assertEqual(budget.take(5, 0), 5)

    def test_a_busy_budget_answers_503_and_closes(self):
        cases = [
            ("/v1/chat/completions", "_payload_or_error",
             ("openai", 503, "server_error")),
            ("/v1/messages", "_payload_or_error",
             ("anthropic", 503, "overloaded_error")),
            ("/v1/images/generations", "_payload_or_error_for_media",
             ("openai", 503, "server_error")),
        ]
        for path, method, expected in cases:
            with self.subTest(path=path):
                budget = self.use(1024)
                budget.take(1024, 0)
                reader = CountingReader(b"{}")
                handler = make_handler({"Content-Length": "2"}, rfile=reader,
                                       path=path)
                handler.close_connection = False
                calls = []
                handler._error = lambda code, message, err_type="server_error": \
                    calls.append(("openai", code, message, err_type))
                handler._anthropic_error = lambda code, message, err_type=None: \
                    calls.append(("anthropic", code, message, err_type))
                self.assertIsNone(getattr(handler, method)())
                self.assertEqual(len(calls), 1, calls)
                kind, code, message, err_type = calls[0]
                self.assertEqual((kind, code, err_type), expected)
                self.assertIn("WB_BODY_MEMORY_BUDGET_MB", message)
                self.assertTrue(handler.close_connection)
                self.assertTrue(handler._reject_body_after_reply)
                self.assertEqual(reader.read_calls, 0)

    def test_the_env_value_is_read_in_megabytes(self):
        """Module constants are read at import, so each value needs its own process."""
        for raw, expected in (("64", 64 * 1024 * 1024), ("not-a-number", 0),
                              ("-5", 0)):
            with self.subTest(value=raw):
                env = dict(os.environ)
                env["WB_BODY_MEMORY_BUDGET_MB"] = raw
                env["PYTHONPATH"] = ROOT
                done = subprocess.run(
                    [sys.executable, "-c",
                     "import wb_proxy; print(wb_proxy.BODY_MEMORY_BUDGET_BYTES);"
                     " print(wb_proxy._body_budget.limit)"],
                    cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
                self.assertEqual(done.returncode, 0, done.stderr[-2000:])
                self.assertEqual(done.stdout.split(), [str(expected)] * 2)


def _cleanup():
    shutil.rmtree(_WORK, ignore_errors=True)


if __name__ == "__main__":
    try:
        unittest.main(verbosity=2)
    finally:
        _cleanup()
