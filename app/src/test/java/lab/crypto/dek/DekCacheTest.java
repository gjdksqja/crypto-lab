package lab.crypto.dek;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;

/** K04 — 캐시 규칙. 1시간을 기다리지 않고 가짜 시계로 경계를 확인한다. */
class DekCacheTest {

    private final AtomicLong now = new AtomicLong(-5); // nanoTime 은 음수일 수도 있다
    private final DekCache cache = new DekCache(Duration.ofHours(1), 32, now::get);
    private final byte[] dek = filled(7);

    private static byte[] filled(int b) {
        byte[] k = new byte[32];
        Arrays.fill(k, (byte) b);
        return k;
    }

    private static DekCache.Key key(String tenant, int generation) {
        return new DekCache.Key(tenant, UUID.randomUUID(), generation);
    }

    @Test
    void expiresOneHourAfterLoadEvenIfReadContinuously() {
        DekCache.Key k = key("tenant-a", 1);
        cache.put(k, dek);
        for (int minute = 0; minute < 60; minute++) {
            assertTrue(cache.get(k).isPresent(), minute + "분");
            now.addAndGet(Duration.ofMinutes(1).toNanos());
        }
        assertTrue(cache.get(k).isEmpty(), "정확히 1시간");
    }

    @Test
    void justBeforeOneHourIsStillUsable() {
        DekCache.Key k = key("tenant-a", 1);
        cache.put(k, dek);
        now.addAndGet(Duration.ofHours(1).toNanos() - 1);
        assertTrue(cache.get(k).isPresent());
    }

    @Test
    void expiredKeysAreRemovedWithoutAnyRequest() {
        cache.put(key("tenant-a", 1), dek);
        now.addAndGet(Duration.ofHours(1).toNanos());
        cache.removeExpired(); // 1분마다 도는 정리 작업
        assertEquals(0, cache.size());
    }

    @Test
    void wipingACallersCopyDoesNotBreakTheCache() {
        DekCache.Key k = key("tenant-a", 1);
        byte[] mine = dek.clone();
        cache.put(k, mine);
        Arrays.fill(mine, (byte) 0);
        Arrays.fill(cache.get(k).orElseThrow(), (byte) 0);
        assertArrayEquals(dek, cache.get(k).orElseThrow());
    }

    @Test
    void thirtyThirdKeyPushesOutTheOldest() {
        DekCache.Key first = key("tenant-a", 1);
        DekCache.Key second = key("tenant-a", 2);
        cache.put(first, dek);
        cache.put(second, dek);
        for (int g = 3; g <= 33; g++) {
            cache.put(key("tenant-a", g), dek);
        }
        assertEquals(32, cache.size());
        assertTrue(cache.get(first).isEmpty());
        assertTrue(cache.get(second).isPresent());
    }

    @Test
    void tenantAndGenerationAreSeparate() {
        UUID id = UUID.randomUUID();
        cache.put(new DekCache.Key("tenant-a", id, 1), dek);
        assertTrue(cache.get(new DekCache.Key("tenant-b", id, 1)).isEmpty());
        assertTrue(cache.get(new DekCache.Key("tenant-a", id, 2)).isEmpty());
    }

    @Test
    void zeroTtlDisablesTheCache() {
        DekCache off = new DekCache(Duration.ZERO, 32, now::get);
        DekCache.Key k = key("tenant-a", 1);
        off.put(k, dek);
        assertTrue(off.get(k).isEmpty());
        assertEquals(0, off.size());
    }
}
