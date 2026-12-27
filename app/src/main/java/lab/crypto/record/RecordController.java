package lab.crypto.record;

import java.util.Map;
import java.util.UUID;

import lab.crypto.LabProperties;
import lab.crypto.auth.Actor;
import lab.crypto.auth.CallerFilter;
import lab.crypto.record.RecordService.CreatedRecord;
import lab.crypto.record.RecordService.ReadRecord;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * API (이 연결에서 앱은 "서버"이고, 인증은 CallerFilter, 인가는 RecordService 가 집행한다).
 * <pre>
 * GET  /api/health                 인증 없음
 * POST /api/records                {"field_name": "contact", "value": "..."} → 201
 *                                  (doc_no 는 선택. 같은 회사에 이미 있으면 409)
 * GET  /api/records/{record_id}    → 200 (같은 회사만, 다른 회사면 403)
 * GET  /api/records/by-doc-no/{doc_no} → 200 (내 회사에서만 찾음, 없으면 404)
 * GET  /api/tenants/{tenant_id}/records/by-doc-no/{doc_no} → 200 (다른 회사는 유효한 예외 허가가 있을 때만, 없으면 403)
 * </pre>
 */
@RestController
@RequestMapping("/api")
public class RecordController {

    private final RecordService records;
    private final LabProperties props;

    public RecordController(RecordService records, LabProperties props) {
        this.records = records;
        this.props = props;
    }

    public record CreateRequest(String docNo, String fieldName, String value) {
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of("status", "UP", "instance_id", props.instanceId());
    }

    @PostMapping("/records")
    @ResponseStatus(HttpStatus.CREATED)
    public CreatedRecord create(@RequestAttribute(CallerFilter.ACTOR_ATTR) Actor actor,
            @RequestBody CreateRequest req) {
        return records.create(actor, req.docNo(), req.fieldName(), req.value());
    }

    @GetMapping("/records/{recordId}")
    public ReadRecord read(@RequestAttribute(CallerFilter.ACTOR_ATTR) Actor actor, @PathVariable UUID recordId) {
        return records.read(actor, recordId);
    }

    @GetMapping("/records/by-doc-no/{docNo}")
    public ReadRecord readByDocNo(@RequestAttribute(CallerFilter.ACTOR_ATTR) Actor actor, @PathVariable String docNo) {
        return records.readByDocNo(actor, docNo);
    }

    @GetMapping("/tenants/{tenantId}/records/by-doc-no/{docNo}")
    public ReadRecord readFromTenant(@RequestAttribute(CallerFilter.ACTOR_ATTR) Actor actor,
            @PathVariable String tenantId, @PathVariable String docNo) {
        return records.readFromTenant(actor, tenantId, docNo);
    }
}
