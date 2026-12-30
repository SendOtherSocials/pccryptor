import org.bouncycastle.crypto.digests.CSHAKEDigest;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CoderResult;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.util.Arrays;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Функция выработки ключа (KDF) для Threefish-1024
 * <p>
 * Класс отвечает за подготовку материалов ключа для блочного шифра
 * Threefish-1024 (размер блока составляет 128 байт)
 * Он предоставляет контейнер {@link DerivedKey} с двумя полями:
 * <ul>
 *   <li>{@code key128} – 128-байтный ключ шифрования для Threefish-1024</li>
 *   <li>{@code salt} – соль, необходимая для детерминированного восстановления ключа при расшифровке</li>
 * </ul>
 *
 * <p>Замечания по безопасности:
 * <ul>
 *   <li>Массивы внутри {@code DerivedKey} являются изменяемыми и возвращаются «как есть»
 *   Это сделано намеренно ради эффективности
 *   Если требуется строгий неизменяемый контракт, создавайте защитные копии перед передачей</li>
 *   <li>Настоятельно рекомендуется гарантированно затирать содержимое чувствительных массивов
 *   после использования (см. утилиты наподобие {@code SecureWipeUtil.secureWipe(...)})</li>
 * </ul>
 *
 * <p>Детали реализации:
 * <ul>
 *   <li>Для вывода мастер-ключа используется PBKDF2WithHmacSHA256 с 300 000 итераций,
 *   результатом является массив длиной 64 байта</li>
 *   <li>Далее применяется cSHAKE256 с доменным разделением для расширения мастер-ключа
 *   до 128 байт, что соответствует размеру блока Threefish-1024</li>
 *   <li>Соль должна храниться вместе с шифртекстом, чтобы обеспечить корректное восстановление
 *   ключа во время расшифровки</li>
 * </ul>
 */
public enum ThreefishKDF {
    ;
    // Размер блока Threefish-1024 в байтах: 1024 бита = 128 байт:
    public static final int THREEFISH_BLOCK_BYTES = 128;// 1024 бит
    // Константа длины соли для файла:
    public static final int DEFAULT_SALT_LEN_FILE = 32;
    // Константа длины соли для текста:
    public static final int DEFAULT_SALT_LEN_TEXT = 12;
    // Количество итераций PBKDF2 для выработки мастер-ключа:
    private static final int PBKDF2_ITERATIONS = 300_000;
    // Строка с информацией для доменного разделения в cSHAKE256:
    private static final String KDF_INFO = "Threefish-1024/Key/PBKDF2-SHA256;i=" + PBKDF2_ITERATIONS + ";v=1";
    // Глобальная таблица шестнадцатеричных символов (немутируемая по контракту):
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    /**
     * Контейнер производных материалов KDF
     * <p>Содержит 128-байтный ключ для Threefish и соль, использованную при выводе ключа
     * Поля публичны и помечены как {@code final}, чтобы ссылка не менялась, однако содержимое массивов
     * остаётся изменяемым (mutable)
     */
    public static final class DerivedKey {
        // 128-байтный симметричный ключ для Threefish-1024 (длина соответствует размеру блока):
        public final byte[] key128;

        // Соль, необходимая для повторного получения того же ключа из пароля на стороне расшифровки:
        public final byte[] salt;

        /**
         * Пакетный конструктор (package-private): создавать следует через фабричные методы KDF
         *
         * @param k - Готовый 128-байтный ключ (ожидается длина 128)
         * @param s - Cоль (не нулевая длина; политика длины зависит от реализации KDF)
         *          <p><b>ВНИМАНИЕ:</b> Массивы не копируются намеренно (ради производительности)
         *          Вызывающая сторона обязана обращаться с ними как с чувствительными данными
         *          и затирать/копировать при необходимости
         * @noinspection AssignmentOrReturnOfFieldWithMutableType
         */
        DerivedKey(byte[] k, byte[] s) {
            // Присваиваем ссылку на готовый массив ключа (без защитной копии):
            this.key128 = k;
            // Присваиваем ссылку на массив соли (без защитной копии):
            this.salt = s;
        }
    }

    /**
     * Контейнер пары ключей для шифрования и аутентификации, а также использованной соли:
     *
     * <p><b>Состав:</b>
     * <ul>
     *   <li>{@code encKey128} - 128-байтный ключ для Threefish-1024 (размер блока)</li>
     *   <li>{@code macKey32}  - 32-байтный ключ для HMAC/KMAC (рекомендованный размер для HMAC-SHA256)</li>
     *   <li>{@code salt}      - Соль, использованная при KDF, чтобы можно было воспроизвести ключи</li>
     * </ul>
     *
     * <p><b>Безопасность:</b> Массивы возвращаются «как есть» без копирования ради эффективности.
     * Вызывающая сторона отвечает за своевременную очистку содержимого после использования</p>
     */
    // Объявление публичного финального вложенного класса-контейнера ключей:
    @SuppressWarnings("AssignmentOrReturnOfFieldWithMutableType")
    public static final class EncMacKeys {
        // Объявление публичного финального поля с 128-байтным ключом шифрования:
        public final byte[] encKey128;
        // Объявление публичного финального поля с 32-байтным ключом аутентификации:
        public final byte[] macKey32;
        // Объявление публичного финального поля с солью для воспроизводимости ключей:
        public final byte[] salt;

        // Объявление пакетного конструктора для инициализации всех полей:
        EncMacKeys(byte[] encKey128, byte[] macKey32, byte[] salt) {
            // Присваивание ссылки на массив ключа шифрования без защитной копии:
            this.encKey128 = encKey128;
            // Присваивание ссылки на массив ключа MAC без защитной копии:
            this.macKey32 = macKey32;
            // Присваивание ссылки на массив соли без защитной копии:
            this.salt = salt;
        }
    }

    /**
     * Детерминированно выводит пару ключей (encKey128, macKey32) из пароля и соли:
     *
     * <p><b>Алгоритм:</b>
     * <ul>
     *   <li>PBKDF2WithHmacSHA256(password, salt, iters=300k) → master (64 байта)</li>
     *   <li>cSHAKE256(master, N="KDF-ENC+MAC", S=KDF_INFO) → km (160 байт)</li>
     *   <li>km[0..127] → encKey128, km[128..159] → macKey32</li>
     * </ul>
     *
     * <p><b>Очистка:</b> Временные буферы master, passwordUtf8 и km затираются перед возвратом</p>
     *
     * @param passwordUtf8 - Пароль в UTF-8 байтах (будет очищён внутри метода)
     * @param salt         - Соль, используемая для воспроизводимости ключей
     * @return Контейнер с ключом шифрования, ключом MAC и солью
     */
    // Объявление публичного статического метода KDF из пароля и соли:
    public static EncMacKeys deriveEncMacFromPassword(byte[] passwordUtf8, byte[] salt) {
        // Вычисление мастер-ключа через PBKDF2 (64 байта):
        byte[] master = pbkdf2(passwordUtf8, salt, PBKDF2_ITERATIONS, 64);
        // Расширение мастер-ключа до 160 байт с доменным разделением под пару (ENC+MAC):
        byte[] km = cshakeExpand(master, "KDF-ENC+MAC", KDF_INFO, 160);
        // Извлечение 128-байтного ключа шифрования из начала буфера:
        byte[] encKey128 = Arrays.copyOfRange(km, 0, 128);
        // Извлечение 32-байтного ключа MAC из хвоста буфера:
        byte[] macKey32 = Arrays.copyOfRange(km, 128, 160);
        // Затирание мастер-ключа из PBKDF2:
        SecureWipeUtil.wipe(master);
        // Затирание исходного пароля в байтах:
        SecureWipeUtil.wipe(passwordUtf8);
        // Затирание промежуточного буфера расширения:
        SecureWipeUtil.wipe(km);
        // Возврат контейнера с ключами и используемой солью:
        return new EncMacKeys(encKey128, macKey32, salt);
    }

    /**
     * Вычисляет детерминированный идентификатор appId из пароля и сообщения через PRF:
     *
     * <p>Схема вычисления:
     * <ol>
     *   <li>hPwd = SHA3-256(passwordUtf8)</li>
     *   <li>hMsg = SHA3-256(messageBytes)</li>
     *   <li>prf  = HMAC-SHA256(key = hPwd, data = "salt|threefish|v=1" || hMsg)</li>
     *   <li>appId = hex(prf)</li>
     * </ol>
     * Результат является псевдослучайным и детерминированным для пары (пароль, сообщение).</p>
     *
     * <p>Безопасность:
     * <ul>
     *   <li>Входные массивы {@code messageBytes} и {@code passwordUtf8} затираются в блоке {@code finally}.</li>
     *   <li>Временные буферы {@code hPwd}, {@code hMsg}, {@code prf} также затираются в {@code finally}.</li>
     *   <li>Внутренние состояния {@code SHA3Digest} и {@code HMac} сбрасываются вызовами {@code doFinal(...)}; при желании можно вызвать {@code reset()} дополнительно.</li>
     *   <li>Строка-результат неизменяема и не подлежит очистке - она не содержит исходные секреты, а только выход PRF.</li>
     * </ul>
     * </p>
     *
     * @param messageBytes - Байты сообщения; будут очищены внутри метода
     * @param passwordUtf8 - Байты пароля в UTF-8; будут очищены внутри метода
     * @return - Строка из 64 hex-символов (hex(HMAC-SHA256(...)))
     */

    // Объявление приватного статического метода, возвращающего строковый appId:
    private static String appIdFromMsgPwdDet(byte[] messageBytes, byte[] passwordUtf8) {
        // Объявление временных буферов для хэша пароля, хэша сообщения и результата PRF:
        byte[] hPwd = null, hMsg = null, prf = null;
        // Начало защищённого блока для гарантированной очистки секретов:
        try {
            // Создание экземпляра SHA3-256 для хэширования входов:
            org.bouncycastle.crypto.digests.SHA3Digest sha3 = new org.bouncycastle.crypto.digests.SHA3Digest(256);
            // Подача байтов пароля во вход хэш-функции:
            sha3.update(passwordUtf8, 0, passwordUtf8.length);
            // Выделение буфера под 32-байтный хэш пароля:
            hPwd = new byte[32];
            // Завершение вычисления хэша пароля:
            sha3.doFinal(hPwd, 0);
            // Сброс состояния SHA3 перед следующим использованием:
            sha3.reset();
            // Подача байтов сообщения во вход хэш-функции:
            sha3.update(messageBytes, 0, messageBytes.length);
            // Выделение буфера под 32-байтный хэш сообщения:
            hMsg = new byte[32];
            // Завершение вычисления хэша сообщения:
            sha3.doFinal(hMsg, 0);
            // Создание HMAC-SHA256 для построения PRF:
            org.bouncycastle.crypto.macs.HMac hmac = new org.bouncycastle.crypto.macs.HMac(new org.bouncycastle.crypto.digests.SHA256Digest());
            // Инициализация HMAC ключом hPwd:
            hmac.init(new org.bouncycastle.crypto.params.KeyParameter(hPwd));
            // Подготовка доменной строки контекста для разделения областей применения:
            byte[] ctx = "salt|threefish|v=1".getBytes(StandardCharsets.UTF_8);
            // Подача доменного контекста в HMAC:
            hmac.update(ctx, 0, ctx.length);
            // Подача хэша сообщения в HMAC:
            hmac.update(hMsg, 0, hMsg.length);
            // Выделение буфера под 32-байтный выход PRF:
            prf = new byte[32];
            // Завершение вычисления HMAC и запись результата:
            hmac.doFinal(prf, 0);
            // Преобразование результата PRF в шестнадцатеричную строку и возврат:
            return bytesToHex(prf);
            // Начало блока finally, выполняемого всегда:
        } finally {
            // Очистка буфера PRF, если был выделен:
            if (prf != null) SecureWipeUtil.wipe(prf);
            // Очистка хэша сообщения:
            if (hMsg != null) SecureWipeUtil.wipe(hMsg);
            // Очистка хэша пароля:
            if (hPwd != null) SecureWipeUtil.wipe(hPwd);
            // Очистка входного массива messageBytes:
            SecureWipeUtil.wipe(messageBytes);
            // Очистка входного массива passwordUtf8:
            SecureWipeUtil.wipe(passwordUtf8);
        }
    }

    /**
     * Конвертирует массив байт в нижний шестнадцатеричный строковый вид без префикса 0x
     *
     * <p>Производительность: создается один символьный буфер нужного размера, в который
     * по месту записываются пары символов на каждый байт.</p>
     *
     * @param b - Массив байт для кодирования в hex
     * @return - Строка с hex-представлением массива {@code b} в нижнем регистре
     * @noinspection ValueOfIncrementOrDecrementUsed, AssignmentToForLoopParameter
     */

    public static String bytesToHex(byte[] b) {
        // Выделение символьного буфера удвоенной длины (по два символа на байт):
        char[] out = new char[(b.length << 1)];
        // Получение длины входного массива для использования в цикле:
        int n = b.length;
        // Итерация по всем байтам с отдельным счетчиком записи символов:
        for (int i = 0, j = 0; i < n; i++) {
            // Преобразование байта к беззнаковому целому диапазона 0..255:
            int v = (int) b[i] & 0xFF;
            // Запись символа, соответствующего старшей тетраде (четыре старших бита):
            out[j++] = HEX[v >>> 4];
            // Запись символа, соответствующего младшей тетраде (четыре младших бита):
            out[j++] = HEX[v & 0x0F];
        }
        // Создаем строку с хешем в куче:
        String s = new String(out);
        // обнулили символьный буфер:
        Arrays.fill(out, '\0');
        // Создание строки из символьного буфера и возврат результата:
        return s;
    }

    /**
     * Генерирует криптографически стойкую случайную соль
     *
     * @param len - Длина соли в байтах (должна быть больше нуля)
     * @return - Массив случайных байт указанной длины
     * @throws IllegalArgumentException если длина меньше или равна нулю
     */

    public static byte[] generateSalt(int len) {
        // Проверяем, что длина положительная:
        if (len <= 0) throw new IllegalArgumentException("Salt length must be positive");
        // Создаем массив нужной длины:
        byte[] salt = new byte[len];
        // Заполняем массив криптографически стойкими случайными значениями:
        SecureRandomProvider.get().nextBytes(salt);
        // Возвращаем готовую соль:
        return salt;
    }

    /**
     * Генерирует контейнер с 128-байтным ключом и солью из пароля
     * <p>
     * Соль создается заново при каждом вызове и должна храниться рядом с шифртекстом
     * для возможности восстановления ключа при расшифровке
     *
     * @param passwordUtf8 - Пароль в виде массива байт UTF-8
     * @return - Контейнер с ключом и солью
     */

    public static DerivedKey deriveForThreefishFromPassword(byte[] passwordUtf8) {
        // Генерируем соль фиксированной длины:
        byte[] salt = generateSalt(DEFAULT_SALT_LEN_FILE);
        // Получаем ключ из пароля и соли:
        byte[] key128 = deriveForThreefishFromPassword(passwordUtf8, salt);
        // Возвращаем контейнер с ключом и солью:
        return new DerivedKey(key128, salt);
    }

    /**
     * Детерминированно вырабатывает 128-байтный ключ для Threefish-1024 из пароля и соли
     * <p>
     * Использует PBKDF2WithHmacSHA256 для получения мастер-ключа длиной 64 байта,
     * затем применяет cSHAKE256 с доменным разделением для расширения до 128 байт
     * Если пароль и соль одинаковы, результат всегда будет идентичным,
     * что гарантирует возможность корректной расшифровки
     * Все временные данные затираются перед возвратом результата
     *
     * @param passwordUtf8 - Пароль в виде массива байт UTF-8 (будет очищен внутри метода)
     * @param salt         - Соль, сохранённая вместе с шифртекстом
     * @return - Готовый 128-байтный ключ для Threefish-1024
     */

    public static byte[] deriveForThreefishFromPassword(byte[] passwordUtf8, byte[] salt) {
        // Получаем 64-байтный мастер-ключ через PBKDF2:
        byte[] master = pbkdf2(passwordUtf8, salt, PBKDF2_ITERATIONS, 64);
        // Расширяем мастер-ключ до 128 байт с помощью cSHAKE256:
        byte[] key128 = cshakeExpand(master, "KDF", KDF_INFO, THREEFISH_BLOCK_BYTES);
        // Затираем временные данные:
        SecureWipeUtil.wipe(master);
        SecureWipeUtil.wipe(passwordUtf8);
        // Возвращаем итоговый ключ:
        return key128;
    }


    // -------------------- внутренние утилиты --------------------

    /**
     * Выполняет PBKDF2WithHmacSHA256 для получения ключа заданной длины из пароля и соли
     * <p>
     * Пароль декодируется из UTF-8 напрямую в char[], что исключает промежуточные объекты String
     * В случае некорректных байтов UTF-8 будет выброшено исключение
     * Все временные данные (pwdUtf8, char[]) гарантированно затираются после использования
     *
     * @param pwdUtf8    - Пароль в виде массива байт UTF-8 (будет очищен внутри метода)
     * @param salt       - Соль для PBKDF2
     * @param iterations - Количество итераций PBKDF2
     * @param outLen     - Требуемая длина ключа в байтах
     * @return - Ключ длиной {@code outLen} байт
     * @throws IllegalArgumentException - Если пароль не является корректным UTF-8
     * @throws RuntimeException         - Если PBKDF2 недоступен или произошла ошибка генерации
     * @noinspection SameParameterValue
     */
    private static byte[] pbkdf2(byte[] pwdUtf8, byte[] salt, int iterations, int outLen) {
        // Создаем буфер символов размером с длину входного пароля в байтах:
        CharBuffer cb = CharBuffer.allocate(pwdUtf8.length);
        // Создаем новый декодер UTF-8 для преобразования байтов в символы:
        CharsetDecoder dec = StandardCharsets.UTF_8
                // Получаем CharsetDecoder для UTF-8:
                .newDecoder()
                // Если встретится некорректная (поломанная) последовательность байт UTF-8 → выбросить исключение:
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                // Если встретится байт, который нельзя отобразить в символ → выбросить исключение:
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT);

        try {
            // Декодируем байты пароля в символы, записывая в буфер:
            CoderResult result = dec.decode(ByteBuffer.wrap(pwdUtf8), cb, true);
            // Если декодер вернул ошибку - выбрасываем исключение:
            if (result.isError()) result.throwException();
            // Переводим буфер в режим чтения:
            cb.flip();
            // Создаем массив char[] нужного размера:
            char[] pwdChars = new char[cb.remaining()];
            // Копируем символы из буфера в массив:
            cb.get(pwdChars);
            try {
                // Создаем спецификацию для PBKDF2 (пароль, соль, итерации, длина ключа в битах):
                KeySpec spec = new PBEKeySpec(pwdChars, salt, iterations, outLen << 3);
                // Получаем фабрику PBKDF2 с HMAC-SHA256:
                SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
                // Генерируем ключ и возвращаем его в виде массива байт:
                return skf.generateSecret(spec).getEncoded();
            } finally {
                // Затираем массив символов пароля:
                SecureWipeUtil.wipe(pwdChars);
            }
        } catch (java.nio.charset.CharacterCodingException e) {
            // Если пароль невалидный UTF-8 - бросаем исключение:
            throw new IllegalArgumentException("Password bytes are not valid UTF-8", e);
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            // Ошибки в PBKDF2 считаем фатальными и заворачиваем в RuntimeException:
            throw new RuntimeException("PBKDF2 error", e);
        } finally {
            // Затираем массив байт пароля:
            SecureWipeUtil.wipe(pwdUtf8);
            // Если у буфера есть собственный массив - тоже затираем:
            if (cb.hasArray()) SecureWipeUtil.wipe(cb.array());
            // Сбрасываем внутреннее состояние декодера:
            dec.reset();
        }
    }

    /**
     * Выполняет расширение или сжатие входных данных с помощью алгоритма cSHAKE256
     * Использует доменное разделение через параметры functionName и customization
     * Это гарантирует уникальность результата в разных контекстах применения
     * На выходе получается массив указанной длины outLen, пригодный для использования как ключ
     * Временные массивы, содержащие строки functionName и customization, затираются после использования
     *
     * @param input         - Входные данные (например, мастер-ключ)
     * @param functionName  - Имя функции для доменного разделения (строка)
     * @param customization - Контекст применения (уникальная строка)
     * @param outLen        - Желаемая длина результата в байтах
     * @return - Байтовый массив длиной outLen с результатом работы cSHAKE256
     * @noinspection SameParameterValue
     */
    private static byte[] cshakeExpand(byte[] input, String functionName, String customization, int outLen) {
        // Преобразуем строку functionName в байты UTF-8 (имя функции для доменного разделения):
        byte[] N = functionName.getBytes(StandardCharsets.UTF_8);
        // Преобразуем строку customization в байты UTF-8 (уникальный контекст применения):
        byte[] S = customization.getBytes(StandardCharsets.UTF_8);
        // Создаём экземпляр cSHAKE256, передаём N и S для доменного разделения:
        CSHAKEDigest cshake = new CSHAKEDigest(256, N, S);
        // Добавляем в состояние хэш-функции входные данные (например, мастер-ключ):
        cshake.update(input, 0, input.length);
        // Создаём массив для результата указанной длины outLen:
        byte[] out = new byte[outLen];
        // Выполняем вывод (XOF) в массив out:
        cshake.doOutput(out, 0, out.length);
        // Затираем массив N (чувствительные данные о functionName):
        SecureWipeUtil.wipe(N);
        // Затираем массив S (чувствительные данные о customization):
        SecureWipeUtil.wipe(S);
        // Возвращаем готовый результат:
        return out;
    }
}