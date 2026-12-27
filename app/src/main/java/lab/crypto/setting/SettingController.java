package lab.crypto.setting;

import java.util.Map;
import java.util.Set;

import lab.crypto.auth.Actor;
import lab.crypto.auth.CallerFilter;
import lab.crypto.setting.SettingService.Settings;
import lab.crypto.web.LabException;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 회사 설정 (DESIGN.md 17.4절). 운영자만 쓸 수 있다 (SecurityConfig).
 * <pre>
 * GET   /api/settings   → {"tenant_id", "version", "settings": {"print_limit": 100, ...}}
 * PATCH /api/settings   {"version": 7, "changes": {"print_limit": 50}} → 바뀐 설정
 * </pre>
 */
@RestController
@RequestMapping("/api/settings")
public class SettingController {

    private final SettingService settings;

    public SettingController(SettingService settings) {
        this.settings = settings;
    }

    @GetMapping
    public Settings read(@RequestAttribute(CallerFilter.ACTOR_ATTR) Actor actor) {
        return settings.read(actor.tenantId());
    }

    /** 본문을 Map 으로 받아 약속한 항목만 있는지 직접 본다. DTO 로 받으면 모르는 항목(예: tenant_id)이 조용히 버려진다. */
    @PatchMapping
    public Settings change(@RequestAttribute(CallerFilter.ACTOR_ATTR) Actor actor, @RequestBody Map<String, Object> body) {
        if (!body.keySet().equals(Set.of("version", "changes")) || !(body.get("version") instanceof Integer version)
                || !(body.get("changes") instanceof Map<?, ?> changes) || changes.size() != 1) {
            throw LabException.badRequest();
        }
        Map.Entry<?, ?> change = changes.entrySet().iterator().next();
        return settings.change(actor, version, change.getKey().toString(), change.getValue());
    }
}
