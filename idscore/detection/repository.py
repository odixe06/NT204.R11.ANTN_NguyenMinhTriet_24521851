# file này là Rule Repository / Indexer: lưu các rule valid và chọn rule ứng viên cho một event
# hợp đồng của module; API: RuleRepository(rules), candidates(event), stats(), describe(), rules, len()
#
# chiều phụ thuộc: repository chỉ dùng idscore.models (Rule, Event), không import matcher,
# generator hay engine
#
# input : list[Rule] từ loader (chỉ nhận rule valid); khi tra cứu: một Event
# output: candidates(event) -> list[Rule], tập ứng viên theo protocol (IP, TCP, UDP) và port,
#         giữ thứ tự nạp; đây là tập thừa, matcher mới quyết định match thật
#
# loader không kiểm tra sid trùng giữa các rule nên repository xử lý khi nhận rule valid:
# cảnh báo và giữ rule nạp trước, nếu không một sid sinh hai Detection Event
#
# index dựng một lần trong constructor theo protocol, phía nguồn/đích và port;
# bucket chỉ lưu số thứ tự nạp của rule, matcher kiểm tra IP
#
# repository KHÔNG được:
#   - so khớp content, flags, dsize hay flow (việc của matcher)
#   - parse rule hoặc đọc file (việc của rule_parser, loader)
#   - sửa Rule sau khi đã index, hay sửa Event

import logging
from dataclasses import dataclass, field

from idscore.models.event import Event
from idscore.models.rule import (
    RULE_DIR_BI,
    RULE_PROTO_IP,
    RULE_PROTO_TCP,
    RULE_PROTO_UDP,
    RULE_VALID,
    PortRange,
    Rule,
)

logger = logging.getLogger(__name__)


@dataclass
class _PortBucket:
    exact: dict[int, list[int]] = field(default_factory=dict) # port đơn -> các rule
    ranges: list[tuple[int, int, int]] = field(default_factory=list) # (low, high, rule)


@dataclass
class _PortIndex:
    src: _PortBucket = field(default_factory=_PortBucket)
    dst: _PortBucket = field(default_factory=_PortBucket)
    any: list[int] = field(default_factory=list) # cả hai port đều any

    def port_entries(self) -> tuple[dict[int, set[int]], set[tuple[int, int, int]]]:
        # Giữ dạng thống kê theo port. Rule <> góp một lần dù có mặt ở cả hai phía.
        exact: dict[int, set[int]] = {}
        for bucket in (self.src, self.dst):
            for port, positions in bucket.exact.items():
                exact.setdefault(port, set()).update(positions)
        ranges = set(self.src.ranges)
        ranges.update(self.dst.ranges)
        return exact, ranges


def _is_single(port: PortRange | None) -> bool:
    return port is not None and port[0] == port[1]


class RuleRepository:
    def __init__(self, rules: list[Rule]) -> None:
        self._rules: list[Rule] = [] # rule valid, vị trí trong list là thứ tự nạp
        self._tcp = _PortIndex()
        self._udp = _PortIndex()
        self._ip_rules: list[int] = [] # rule ip khớp cả TCP lẫn UDP, port luôn any
        self.skipped_not_valid = 0
        self.duplicate_sid = 0

        by_sid: dict[int, Rule] = {}
        for rule in rules:
            if rule.status != RULE_VALID:
                # loader đã cảnh báo từng rule hỏng, ở đây chỉ đếm để không log trùng
                self.skipped_not_valid += 1
                logger.debug("Rule %s:%d is %s, not indexed", rule.source_file, rule.line_no, rule.status)
                continue
            first = by_sid.get(rule.sid) if rule.sid is not None else None
            if first is not None:
                # giữ rule nạp trước vì thứ tự rule_files là thứ tự ưu tiên người cấu hình chọn
                # (chưa chắc Snort xử lý sid trùng thế nào; Snort định danh bằng gid:sid, gid chưa hỗ trợ)
                self.duplicate_sid += 1
                logger.warning(
                    "Rule %s:%d has the same sid %d as %s:%d, skipped",
                    rule.source_file, rule.line_no, rule.sid, first.source_file, first.line_no,
                )
                continue
            if rule.protocol not in (RULE_PROTO_TCP, RULE_PROTO_UDP, RULE_PROTO_IP):
                self.skipped_not_valid += 1
                logger.warning(
                    "Rule %s:%d has protocol %r that cannot be indexed, skipped",
                    rule.source_file, rule.line_no, rule.protocol,
                )
                continue
            if rule.sid is not None:
                by_sid[rule.sid] = rule
            self._add(rule)

        stats = self.stats()
        logger.info(
            "Rules indexed: indexed=%d skipped_not_valid=%d duplicate_sid=%d",
            stats["indexed"], stats["skipped_not_valid"], stats["duplicate_sid"],
        )

    # Chọn một điều kiện port: port đơn trước range, cùng loại ưu tiên đích.
    # Rule <> cần tra điều kiện đó ở cả hai phía của event.
    def _add(self, rule: Rule) -> None:
        position = len(self._rules)
        self._rules.append(rule)
        if rule.protocol == RULE_PROTO_IP:
            self._ip_rules.append(position)
            return

        index = self._tcp if rule.protocol == RULE_PROTO_TCP else self._udp
        choices = (
            (rule.dst_port, index.dst, index.src),
            (rule.src_port, index.src, index.dst),
        )
        selected = next((choice for choice in choices if _is_single(choice[0])), None)
        if selected is None:
            selected = next((choice for choice in choices if choice[0] is not None), None)
        if selected is None:
            index.any.append(position)
            return

        (low, high), forward, reverse = selected
        buckets = (forward, reverse) if rule.direction == RULE_DIR_BI else (forward,)
        for bucket in buckets:
            if low == high:
                bucket.exact.setdefault(low, []).append(position)
            else:
                bucket.ranges.append((low, high, position))

    # truy cập chỉ đọc: index dựng một lần, không có hàm thêm hay xóa rule
    @property
    def rules(self) -> tuple[Rule, ...]:
        return tuple(self._rules)

    def __len__(self) -> int:
        return len(self._rules)

    # tập rule ứng viên cho một event, theo thứ tự nạp; là tập thừa, matcher mới quyết định match thật
    # Kiểm tra phía của port đã index. Matcher vẫn kiểm tra đầy đủ header và các option.
    def candidates(self, event: Event) -> list[Rule]:
        if event.transport_protocol == RULE_PROTO_TCP:
            index = self._tcp
        elif event.transport_protocol == RULE_PROTO_UDP:
            index = self._udp
        else:
            # UNKNOWN hoặc malformed không có transport nên không khớp rule nào, kể cả rule ip
            return []

        found = set(self._ip_rules)
        found.update(index.any)
        for port, bucket in ((event.src_port, index.src), (event.dst_port, index.dst)):
            if not isinstance(port, int) or isinstance(port, bool):
                continue
            found.update(bucket.exact.get(port, ()))
            for low, high, position in bucket.ranges:
                if low <= port <= high:
                    found.add(position)
        # list mới mỗi lần gọi để nơi gọi sửa cũng không ảnh hưởng index
        return [self._rules[position] for position in sorted(found)]

    # thống kê tĩnh của index (không đếm số lần gọi candidates, đó là việc của Evaluation Engine)
    # tổng rule ở mọi bucket cộng IP phải bằng indexed
    def stats(self) -> dict:
        def group(index: _PortIndex) -> dict:
            exact, ranges = index.port_entries()
            return {
                "exact_ports": len(exact),
                "exact_rules": sum(len(positions) for positions in exact.values()),
                "ranges": len(ranges),
                "any": len(index.any),
            }

        return {
            "indexed": len(self._rules),
            "skipped_not_valid": self.skipped_not_valid,
            "duplicate_sid": self.duplicate_sid,
            "TCP": group(self._tcp),
            "UDP": group(self._udp),
            "IP": len(self._ip_rules),
        }

    # nội dung bucket dạng sid thay cho số thứ tự nạp, dict/list mới (port exact sắp tăng dần)
    def describe(self) -> dict:
        def sids(positions) -> list[int | None]:
            return [self._rules[position].sid for position in positions]

        def group(index: _PortIndex) -> dict:
            exact, ranges = index.port_entries()
            return {
                "exact": {port: sids(sorted(exact[port])) for port in sorted(exact)},
                "ranges": [[low, high, self._rules[pos].sid]
                           for low, high, pos in sorted(ranges, key=lambda entry: entry[2])],
                "any": sids(index.any),
            }

        return {"TCP": group(self._tcp), "UDP": group(self._udp), "IP": sids(self._ip_rules)}
