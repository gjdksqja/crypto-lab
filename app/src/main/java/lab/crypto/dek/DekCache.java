package lab.crypto.dek;

import java.time.Duration;
import java.util.Arrays;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.LongSupplier;

import jakarta.annotation.PreDestroy;

import lab.crypto.LabProperties;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * 푼 데이터 키를 이 서버의 메모리에만 잠시 둔다. 다른 서버와 공유하지 않고 디스크에도 쓰지 않는다.
 *
 * <ul>
 *   <li>유지 시간은 적재한 때부터 센다. 조회해도 늘어나지 않는다.</li>
 *   <li>권한은 여기서 판단하지 않는다. 회사 확인과 예외 허가는 매 요청 DB 로 확인한 뒤에 들어온다.</li>
 *   <li>넣고 꺼낼 때 모두 복사한다. 요청이 끝나면 호출자가 자기 사본을 0으로 지우기 때문이다.</li>
 * </ul>
 */
@Component
public class DekCache {

    /** dek_id 만으로도 유일하지만 회사와 세대가 섞이면 안 되므로 함께 넣는다. */
    public record Key(String tenantId, UUID dekId, int generation) {
    }

    private record Entry(byte[] key, long loadedAt) {
    }

    private final Map<Key, Entry> entries = new LinkedHashMap<>(); // 적재한 순서
    private final long ttlNanos;
    private final int maxEntries;
    private final LongSupplier nanoTime;

    @Autowired
    public DekCache(LabProperties props) {
        this(props.dekCacheTtl(), props.dekCacheMaxEntries(), System::nanoTime); // 시스템 시각을 바꿔도 영향이 없다
    }

    DekCache(Duration ttl, int maxEntries, LongSupplier nanoTime) {
        this.ttlNanos = ttl.toNanos();
        this.maxEntries = maxEntries;
        this.nanoTime = nanoTime;
    }

    public synchronized Optional<byte[]> get(Key key) {
        removeExpired();
        return Optional.ofNullable(entries.get(key)).map(e -> e.key().clone());
    }

    public synchronized void put(Key key, byte[] dek) {
        if (ttlNanos <= 0 || maxEntries <= 0) {
            return;
        }
        removeExpired();
        wipe(entries.remove(key));
        Iterator<Entry> oldest = entries.values().iterator();
        while (entries.size() >= maxEntries) {
            wipe(oldest.next());
            oldest.remove();
        }
        entries.put(key, new Entry(dek.clone(), nanoTime.getAsLong()));
    }

    public synchronized void remove(Key key) {
        wipe(entries.remove(key));
    }

    public synchronized List<Key> keys() {
        removeExpired();
        return List.copyOf(entries.keySet());
    }

    /** 요청이 없어도 만료된 키가 메모리에 남지 않게 한다. */
    @Scheduled(fixedDelay = 60_000)
    synchronized void removeExpired() {
        long now = nanoTime.getAsLong();
        entries.values().removeIf(e -> {
            boolean expired = now - e.loadedAt() >= ttlNanos;
            if (expired) {
                wipe(e);
            }
            return expired;
        });
    }

    @PreDestroy
    synchronized void clear() {
        entries.values().forEach(DekCache::wipe);
        entries.clear();
    }

    synchronized int size() {
        return entries.size();
    }

    private static void wipe(Entry e) {
        if (e != null) {
            Arrays.fill(e.key(), (byte) 0);
        }
    }
}
