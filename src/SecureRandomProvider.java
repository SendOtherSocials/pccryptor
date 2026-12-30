import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.prng.BasicEntropySourceProvider;
import org.bouncycastle.crypto.prng.EntropySource;
import org.bouncycastle.crypto.prng.SP800SecureRandom;
import org.bouncycastle.crypto.prng.SP800SecureRandomBuilder;

import java.security.SecureRandom;

/**
 * Потокобезопасный провайдер безопасного генератора случайных чисел
 * на базе SP800 SecureRandom с использованием SHA-512
 * <p>Каждый поток получает собственный экземпляр {@link SP800SecureRandom}, основанный на DRBG
 * (Deterministic Random Bit Generator) стандарта NIST SP 800-90A.</p>
 * <p>Используется {@link ThreadLocal} для обеспечения независимости генераторов между потоками.</p>
 * Не делиться одним экземпляром {@code SecureRandom} между потоками — может привести к снижению безопасности!
 */
public final class SecureRandomProvider {// Финальный класс, чтобы предотвратить наследование (безопасность + контроль)

    private SecureRandomProvider() {
    }

    // Используем ThreadLocal для обеспечения отдельного генератора для каждого потока:
    private static final ThreadLocal<SP800SecureRandom> THREAD_LOCAL_RANDOM = ThreadLocal.withInitial(() -> {
        // Базовый SecureRandom — только для сбора энтропии, не используется напрямую:
        SecureRandom base = new SecureRandom();// Только для генерации энтропии
        // Получаем 512 бит энтропии с возможностью блокировки (true — разрешает блокировку):
        EntropySource entropySource = new BasicEntropySourceProvider(base, true).get(512);
        // Строим SP800SecureRandom на основе SHA-512 и полученной энтропии:
        return new SP800SecureRandomBuilder(base, true)
                .buildHash(new SHA512Digest(), entropySource.getEntropy(), false);// false — не prediction resistant
    });

    /**
     * Возвращает потокобезопасный {@link SP800SecureRandom} для текущего потока
     * @return экземпляр {@link SP800SecureRandom}, привязанный к текущему потоку
     */
    public static SP800SecureRandom get() {
        return THREAD_LOCAL_RANDOM.get();
    }
}