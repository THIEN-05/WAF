# AGENTS.md

## Dự án
Nền tảng bảo vệ website kiểu WAF/CDN-lite gồm 2 phần:
- **Data plane (edge)**: reverse proxy Go, pipeline lọc L7 (access → ratelimit → rules → WAF → bot → cache → proxy).
- **Control plane (CP)**: API, dashboard, billing, snapshot có chữ ký, quản lý edge, ingest log.
Nguồn sự thật thiết kế: `docs/data-plane.md` và `docs/control-plane.md`. Khi mâu thuẫn, mục 2.3 của control-plane.md (hợp đồng CP↔edge) thắng. Nếu thiếu thông tin, chọn mặc định hợp lý, ghi vào `docs/DECISIONS.md`, KHÔNG dừng lại hỏi.

## Quyết định đã chốt (MVP)
- Go 1.22+, một Go module gốc `github.com/example/wafplatform` (đổi sau).
- Dùng chung `pkg/wafcore` (DSL, schema snapshot, schema log, ký/verify Ed25519) giữa edge và CP.
- Edge: net/http + httputil.ReverseProxy tùy biến Transport. Chỉ regexp chuẩn của Go (RE2).
- CP: chi router, pgx + sqlc, goose migration, Postgres, Redis, NATS, ClickHouse, MinIO (S3), River hoặc goroutine scheduler đơn giản.
- Auth tự làm (argon2id, JWT EdDSA 15 phút, refresh xoay vòng). Thanh toán: Stripe test mode, qua interface `PaymentProvider` (có `FakeProvider` cho test).
- KMS/Secrets: viết interface `SecretStore`, bản dev dùng file/env mã hóa, bản prod để sau (AWS).
- Dashboard: Next.js + TypeScript + Tailwind + TanStack Query + Recharts, vi/en.
- Chỉ L7. L3/L4 DDoS ngoài phạm vi.

## Cấu trúc repo
pkg/wafcore/ # DSL, snapshot schema, log schema, sign/verify edge/cmd/edge, edge/internal/{listener,router,reqctx,access,ratelimit,rules,waf,bot,ddos,cache,proxy,response,telemetry,configsync,certs} edge/rulesets/ # managed rules YAML controlplane/cmd/{api,worker,ingest}, controlplane/internal/{auth,tenant,billing,site,rules,certs,snapshot,fleet,analytics,notify,admin,platform} controlplane/migrations/ controlplane/openapi/ web/ # Next.js dashboard deploy/ # docker-compose.yml, Dockerfiles, terraform/ test/ # integration, contract, attack corpus, clean corpus, bench docs/


## Quy tắc code
1. Mỗi phase kết thúc với `make lint test` xanh (golangci-lint, `go test -race ./...`). Viết test cùng lúc với code, không để sau.
2. Edge KHÔNG gọi DB/CP trên đường xử lý request. Config là snapshot bất biến, hoán đổi bằng `atomic.Pointer`. Lấy snapshot 1 lần mỗi request.
3. Rẻ trước, đắt sau; mọi Decision phải có RuleID, Phase, Score, Reason.
4. Mọi tài nguyên có giới hạn: header, body, số rule, kích thước regex, số key bộ đếm, ngân sách thời gian WAF.
5. Log bất đồng bộ, kênh đầy thì bỏ và tăng `log_dropped`; không bao giờ chặn request. Không log body, Authorization, Cookie; redact password/token.
6. Mọi truy vấn DB của tenant phải có `tenant_id`; bật Row-Level Security; API dùng role DB không bypass RLS. Có test IDOR.
7. Bí mật không nằm trong log, không commit. Dùng env + `.env.example`.
8. Idempotent: webhook, job, publish snapshot.
9. Module chỉ gọi nhau qua interface Go; không query bảng của module khác.
10. Ghim phiên bản dependency (go.mod/go.sum, package-lock). Tên thư viện trong docs chỉ là đề xuất.
11. Chỉ viết payload tấn công mẫu ở mức tối thiểu trong `test/corpus` để kiểm thử WAF của chính dự án; không thêm công cụ tấn công.
12. Commit nhỏ, message dạng `phase-N: nội dung`. Cập nhật `docs/PROGRESS.md` cuối mỗi phase (làm xong gì, còn nợ gì, số đo benchmark thực).
13. Không bịa số liệu hiệu năng; chỉ ghi số đo được.
14. Khi một yêu cầu quá lớn, làm bản MVP chạy được trước và ghi TODO có đánh số vào `docs/PROGRESS.md`.
15. Mọi thay đổi migration, query sqlc hoặc OpenAPI phải kèm mã sinh lại trong cùng commit. Trước khi kết thúc, chạy `make check-generated` (gofmt sạch, `go mod tidy`, `make gen`, `git diff --exit-code`); CI dùng cùng target.

## Lệnh chuẩn (Makefile)
`make up` (docker compose dev), `make down`, `make test`, `make lint`, `make bench`, `make gen` (sqlc, oapi-codegen), `make migrate`.
## Quy tắc bổ sung (rút từ thực tế P0–P9c)

### Git và nhánh
- Mỗi phase một nhánh `phase-<id>`; commit dùng nhãn đúng "phase-<id>: <nội dung>". Cấm nhãn kiểu p8-1, p9a-1. TODO dùng mã đúng phase (TODO-P9C-n, không TODO-P10-n cho việc của P9c).
- `git add <đường dẫn cụ thể>`, KHÔNG dùng `git add -A`. Trước commit chạy `git status --short` và xác nhận không có tệp rác (`*.tar.gz`, `perf-results.json`, binary, dump).
- Không push, không merge, không tạo nhánh khi prompt chưa yêu cầu. Thay đổi thuộc phase nào nằm trong commit của phase đó; không gộp các nhóm thay đổi vào một commit.
- Số migration (goose) không trùng giữa các nhánh: kiểm tra `ls controlplane/migrations` trên main trước khi đặt số; không sửa migration đã chạy, chỉ thêm migration mới.
- Mã sinh ra (sqlc, oapi-codegen) PHẢI được commit CÙNG commit với migration/query/OpenAPI nguồn; `make check-generated` phải sạch.

### Bằng chứng và báo cáo
- Máy dev của Codex (Windows) không chạy được: -race, Postgres/Redis/NATS/ClickHouse, Docker, Bash, govulncheck, make. Vì vậy mọi test phụ thuộc dịch vụ thật phải được viết sẵn (build tag integration), nhưng KẾT QUẢ chạy thật do người dùng cung cấp từ WSL/CI. Báo cáo phải nói rõ: "chưa xác minh, lệnh chạy lại là ...". Cấm tuyên bố "CI xanh" khi chưa có kết quả GitHub Actions thật cho đúng commit.
- Kiểm tra tĩnh và unit test KHÔNG thay thế test tích hợp thật: các lỗi từng chỉ lộ trên dịch vụ thật gồm mapping enum CP↔wafcore làm site bị loại khỏi snapshot, câu SQL không kiểu ($3 trong jsonb_build_object), trigger audit sinh dòng mới khi cleanup, quyền bảng mới mở cho waf_api, timeout thư viện Redis không áp context.

### Test tích hợp (bắt buộc cho mọi phase đụng dịch vụ ngoài)
- `CP_INTEGRATION_REQUIRED=1` biến mọi SKIP do thiếu dịch vụ thành LỖI; CI luôn bật.
- Mỗi test tự tạo dữ liệu của nó (hostname/email/tên ngẫu nhiên qua MỘT helper dùng chung bảo đảm hợp lệ: nhãn DNS 1-63 ký tự, tổng <= 253) và tự dọn bằng t.Cleanup; không phụ thuộc dữ liệu lượt trước, test khác hay phần thân test cha; `-run` lọc một subtest phải PASS độc lập.
- Cleanup chạy bằng pool quản trị trong MỘT transaction, thứ tự xóa theo khóa ngoại, xóa audit_logs SAU CÙNG (trigger audit sinh dòng mới khi xóa token/mã), gom mọi lỗi và báo bằng t.Errorf kèm câu SQL; có test tự khám phá (information_schema) bắt bảng mới chưa được dọn.
- Chạy `-race -count=20` HAI LẦN LIÊN TIẾP trên cùng DB không dọn: cả hai phải xanh và dữ liệu dư ở mọi bảng = 0.
- Chứng chỉ mTLS trong test: NotBefore lùi vài phút, NotAfter đủ rộng; chứng chỉ "hết hạn" tạo tường minh đã hết hạn.
- Cổng độ trễ trong CI chỉ dùng điều xác định (0 request sạch bị chặn, 100% payload bị bắt, 0 fuse trip); p99 tuyệt đối chỉ là cảnh báo.

### Phân quyền Postgres (kiểm tra sau MỌI migration)
- Mô hình: waf_api (NOBYPASSRLS, không đăng nhập; login tạm cho test) cho API công khai; waf_worker (BYPASSRLS) cho job nền và dịch vụ nội bộ; bảng toàn cục chỉ waf_worker truy cập.
- Bảng có tenant_id: RLS ENABLE + FORCE, policy USING + WITH CHECK. Bảng không RLS: nằm trong allowlist tường minh trong test kèm lý do (plans: api_sel=t, api_upd=f; còn lại api_sel=f, api_upd=f). KHÔNG nới allowlist để qua test; sửa quyền.
- Cột có tên chứa hash|token|secret|serial|key: waf_api không SELECT được, trừ allowlist tường minh có lý do (certificates.secret_ref phải REVOKE).
- Hàm SECURITY DEFINER: owner waf_worker, search_path cố định (pg_catalog, public), public không EXECUTE, mọi tham số định danh (user/tenant/actor) phải BẰNG current_setting(app.user_id/app.tenant_id), trừ hàm tra cứu theo băm token. Hàm mới phải nằm trong allowlist của test.
- Giới hạn đã chấp nhận: biến phiên chống lỗi logic (IDOR, quên WHERE), KHÔNG chống kẻ chạy SQL tùy ý bằng waf_api. Vì vậy cấm SQL động (guard bằng AST) và chỉ dùng truy vấn tham số hóa.
- Endpoint nhận dữ liệu từ bên ngoài (edge, webhook) nên chạy bằng role hẹp, không BYPASSRLS, nếu khả thi; nếu chưa thì ghi rủi ro trong DECISIONS.md.
- ClickHouse không có RLS: mọi truy vấn đi qua MỘT hàm trung tâm lọc tenant_id VÀ site_id bằng tham số hóa; test quét mã cấm truy vấn ngoài hàm đó.

### Bí mật
- Khóa ký snapshot, khóa CA nội bộ, khóa HMAC challenge, thông tin xác thực origin/SIEM/Slack: chỉ qua SecretStore; không vào log, snapshot dạng rõ, DB dạng rõ, tệp commit, biến môi trường rõ. Test quét log/DB/snapshot tìm giá trị bí mật mẫu. Tệp khóa dev mode 0600, ngoài repo.
- Khi tính năng của gói thiếu cấu hình: HẠ CẤP có kiểm soát (giữ site, tắt tính năng, cảnh báo), KHÔNG loại cả site khỏi snapshot.
- Rollback snapshot = phát version MỚI mang nội dung cũ; edge từ chối version không tăng.

### SSRF và đầu vào ngoài
- Mọi URL do người dùng cấu hình (origin, webhook Slack, SIEM, DNS provider) đi qua pkg/netguard (kiểm tra mọi IP trả về, ghim IP khi dial, không proxy từ biến môi trường, không theo redirect nội bộ).
- RequestID luôn do server sinh; dữ liệu client phản chiếu ra response được escape; log dùng %q.

### Toolchain
- Go theo go.mod (bản vá mới nhất nhánh 1.26); golangci-lint v2.15.0, govulncheck v1.10.0; không //nolint trừ khi chứng minh false positive kèm test (hiện có 10 chỗ đã được duyệt, thêm mới phải ghi DECISIONS.md).