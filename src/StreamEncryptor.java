import org.bouncycastle.crypto.engines.ThreefishEngine;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.TweakableBlockCipherParameters;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.function.IntConsumer;

/**
 * @noinspection CheckForOutOfMemoryOnLargeArrayAllocation
 */
public enum StreamEncryptor {
    ;

    // Константный массив байтов, представляющий сигнатуру зашифрованного файла
    // Здесь записаны ASCII-коды символов 'T', 'F', 'S', '1'
    // Это уникальный "магический" идентификатор, который позволяет определить,
    // что файл был зашифрован с помощью нашего алгоритма Threefish версии 1:
    public static final byte[] ENCRYPTED_FILE_SIGNATURE = new byte[]{
            (byte) 'T',  // Символ 'T' (0x54 в ASCII)
            (byte) 'F',  // Символ 'F' (0x46 в ASCII)
            (byte) 'S',  // Символ 'S' (0x53 в ASCII)
            (byte) '1'   // Цифра '1' (0x31 в ASCII), версия формата
    };
    private static final int THREEFISH_BLOCK_BYTES = 128;// 1024 бит = 128 байт

    /**
     * Параноидально очищает внутренние рабочие состояние ThreefishEngine:
     *
     * <p><b>Методика:</b>
     * <ul>
     *   <li>Переинициализирует движок нулевым ключом и нулевым твиком</li>
     *   <li>Прорабатывает один нулевой блок, чтобы перезаписать внутренние буферы</li>
     * </ul>
     *
     * <p><b>Замечание:</b> Это дополнительная мера гигиены; для производительности её можно отключать флагом</p>
     *
     * @param engine - Экземпляр ThreefishEngine, чьё состояние требуется перезаписать
     */
    // Объявление публичного статического метода для зачистки состояния движка:
    public static void scrubEngine(ThreefishEngine engine) {
        // Выделение нулевого ключа длиной 128 байт (для Threefish-1024):
        byte[] zeroKey = new byte[128];
        // Выделение нулевого твика длиной 16 байт:
        byte[] zeroTweak = new byte[16];
        // Инициализация движка «на шифрование» с нулевым ключом и нулевым твиком:
        engine.init(true, new TweakableBlockCipherParameters(new KeyParameter(zeroKey), zeroTweak));
        // Обработка нулевого блока с записью в новый нулевой буфер для перезаписи внутренних состояний:
        engine.processBlock(new byte[THREEFISH_BLOCK_BYTES], 0, new byte[THREEFISH_BLOCK_BYTES], 0);
    }

    @SuppressWarnings({"NumericCastThatLosesPrecision", "ObjectAllocationInLoop", "MethodCallInLoopCondition", "NestedAssignment"})
    // Объявление метода потокового шифрования:
    public static void encryptStream(InputStream inputStream,
                                     OutputStream outputStream,
                                     byte[] keyBytes,
                                     long totalBytes,
                                     IntConsumer progressCallback) throws IOException {
        // Выделение буфера для чтения исходных данных:
        byte[] buffer = new byte[THREEFISH_BLOCK_BYTES];
        // Выделение буфера для блока с паддингом:
        byte[] padded = new byte[THREEFISH_BLOCK_BYTES];
        // Выделение буфера для блока шифртекста:
        byte[] cipher = new byte[THREEFISH_BLOCK_BYTES];
        // Выделение массива для твика размером 16 байт:
        byte[] tweak = new byte[16];
        // Инициализация счётчика блоков для твика:
        long blockCounter = 0L;
        // Инициализация счётчика обработанных байтов для прогресса:
        long processed = 0L;
        // Инициализация последнего отправленного процента прогресса:
        int lastReported = -1;
        // Объявление ссылки на движок Threefish:
        ThreefishEngine engine = null;
        // Начало защищённого блока выполнения шифрования:
        try {
            // Отправка стартового прогресса при известном totalBytes:
            if (totalBytes > 0L) {
                // Установка последнего прогресса в 0:
                lastReported = 0;
                // Уведомление колбэка о старте:
                progressCallback.accept(0);
            }
            // Создание движка Threefish с блоком 1024 бита:
            engine = new ThreefishEngine(1024);
            // Оборачивание ключа в KeyParameter для движка:
            KeyParameter keyParam = new KeyParameter(keyBytes);
            // Инициализация второй половины твика нулями:
            for (int i = 8; i < 16; i++) tweak[i] = (byte) 0;
            // Объявление переменной для количества прочитанных байтов:
            int read;
            // Чтение входного потока до конца:
            while ((read = inputStream.read(buffer)) != -1) {
                // Запись номера блока в первые 8 байт твика в Big-Endian:
                putLongBE(tweak, blockCounter);
                // Увеличение счётчика блоков для следующей итерации:
                blockCounter++;
                // Создание параметров шифрования с ключом и текущим твиком:
                TweakableBlockCipherParameters params =
                        new TweakableBlockCipherParameters(keyParam, tweak);
                // Инициализация движка на шифрование с текущими параметрами:
                engine.init(true, params);
                // Проверка на последний неполный блок:
                if (read < THREEFISH_BLOCK_BYTES) {
                    // Копирование прочитанных байтов в буфер паддинга:
                    System.arraycopy(buffer, 0, padded, 0, read);
                    // Заполнение остатка блока паддингом 0x7F:
                    Arrays.fill(padded, read, THREEFISH_BLOCK_BYTES, (byte) 0x7F);
                } else {
                    // Копирование полного блока без изменений:
                    System.arraycopy(buffer, 0, padded, 0, THREEFISH_BLOCK_BYTES);
                }
                // Шифрование блока padded в cipher:
                engine.processBlock(padded, 0, cipher, 0);
                // Запись 128 байт шифртекста в выходной поток:
                outputStream.write(cipher);
                // Увеличение счётчика обработанных исходных байтов:
                processed = processed + (long) read;
                // Расчёт и отправка прогресса при известном totalBytes:
                if (totalBytes > 0L) {
                    // Вычисление процента выполнения:
                    int p = (int) ((processed * 100L) / totalBytes);
                    // Проверка изменения процента:
                    if (p != lastReported) {
                        // Обновление последнего процента:
                        lastReported = p;
                        // Уведомление колбэка о прогрессе:
                        progressCallback.accept(p);
                    }
                }
            }
            // Сброс буферов выходного потока на диск:
            outputStream.flush();
            // Принудительная отправка 100 процентов при незавершённом отображении:
            if (totalBytes > 0L && lastReported < 100) progressCallback.accept(100);
        } finally {
            // Перезаписывание внутренних состояний движка при наличии:
            if (engine != null) scrubEngine(engine);
            // Очистка буфера исходных данных:
            SecureWipeUtil.wipe(buffer);
            // Очистка буфера паддинга:
            SecureWipeUtil.wipe(padded);
            // Очистка буфера шифртекста:
            SecureWipeUtil.wipe(cipher);
            // Очистка массива твика:
            SecureWipeUtil.wipe(tweak);
        }
    }

    @SuppressWarnings({"ValueOfIncrementOrDecrementUsed", "ObjectAllocationInLoop", "ImplicitNumericConversion", "NumericCastThatLosesPrecision"})
    // Объявление метода потоковой расшифровки:
    public static void decryptStream(InputStream inputStream,
                                     OutputStream outputStream,
                                     byte[] keyBytes,
                                     long originalSize,
                                     IntConsumer progressCallback) throws IOException {
        // Выделение буфера для чтения блока шифртекста:
        byte[] cipher = new byte[THREEFISH_BLOCK_BYTES];
        // Выделение буфера для расшифрованного блока:
        byte[] plain = new byte[THREEFISH_BLOCK_BYTES];
        // Выделение массива для твика размером 16 байт:
        byte[] tweak = new byte[16];
        // Инициализация счётчика блоков для твика:
        long blockCounter = 0L;
        // Инициализация счётчика реально записанных байтов:
        long written = 0L;
        // Инициализация последнего отправленного процента прогресса:
        int lastReported = -1;
        // Объявление ссылки на движок Threefish:
        ThreefishEngine engine = null;
        // Начало защищённого блока выполнения расшифровки:
        try {
            // Отправка стартового прогресса при известном originalSize:
            if (originalSize > 0) {
                // Установка последнего прогресса в 0:
                lastReported = 0;
                // Уведомление колбэка о старте:
                progressCallback.accept(0);
            }
            // Создание движка Threefish с блоком 1024 бита:
            engine = new ThreefishEngine(1024);
            // Оборачивание ключа в KeyParameter для движка:
            KeyParameter keyParam = new KeyParameter(keyBytes);
            // Инициализация второй половины твика нулями:
            for (int i = 8; i < 16; i++) tweak[i] = 0;
            // Чтение и расшифровка блоков до достижения originalSize:
            while (written < originalSize) {
                // Чтение ровно одного блока шифртекста или выброс EOFException:
                readFully(inputStream, cipher, 0, THREEFISH_BLOCK_BYTES);
                // Запись номера блока в первые 8 байт твика и инкремент:
                putLongBE(tweak, blockCounter++);
                // Создание параметров расшифрования с ключом и текущим твиком:
                TweakableBlockCipherParameters params =
                        new TweakableBlockCipherParameters(keyParam, tweak);
                // Инициализация движка на расшифрование с текущими параметрами:
                engine.init(false, params);
                // Расшифрование блока cipher в plain:
                engine.processBlock(cipher, 0, plain, 0);
                // Вычисление количества байтов для записи без выхода за originalSize:
                int toWrite = (int) Math.min(THREEFISH_BLOCK_BYTES, originalSize - written);
                // Запись только полезных байтов в выходной поток:
                outputStream.write(plain, 0, toWrite);
                // Увеличение счётчика реально записанных байтов:
                written = written + (long) toWrite;
                // Вычисление процента выполнения:
                int p = (int) ((written * 100L) / originalSize);
                // Проверка изменения процента:
                if (p != lastReported) {
                    // Обновление последнего процента:
                    lastReported = p;
                    // Уведомление колбэка о прогрессе:
                    progressCallback.accept(p);
                }
            }
            // Сброс буферов выходного потока на диск:
            outputStream.flush();
            // Принудительная отправка 100 процентов при незавершённом отображении:
            if (originalSize > 0 && lastReported < 100) progressCallback.accept(100);
        } finally {
            // Перезаписывание внутренних состояний движка при наличии:
            if (engine != null) scrubEngine(engine);
            // Очистка буфера шифртекста:
            SecureWipeUtil.wipe(cipher);
            // Очистка буфера открытого текста:
            SecureWipeUtil.wipe(plain);
            // Очистка массива твика:
            SecureWipeUtil.wipe(tweak);
        }
    }

    @SuppressWarnings("SameParameterValue")
    // Объявление метода гарантированного чтения заданного количества байтов:
    private static void readFully(InputStream in, byte[] buf, int off, int len) throws IOException {
        // Инициализация счётчика уже прочитанных байтов:
        int n = 0;
        // Чтение до тех пор, пока не будет набрано len байт:
        while (n < len) {
            // Чтение очередной порции данных:
            int r = in.read(buf, off + n, len - n);
            // Выброс исключения при преждевременном окончании потока:
            if (r < 0) throw new EOFException("Truncated ciphertext block");
            // Увеличение счётчика на количество реально прочитанных байтов:
            n += r;
        }
    }

    /**
     * Записывает 64-битное целое число {@code v} в массив байт {@code a}
     * в формате **Big-Endian** (старшие байты идут первыми)
     * <p>Например, если значение {@code v = 0x1122334455667788L}, то начиная с позиции {@code off}
     * в массив будет записана последовательность байт:
     * <pre>
     *   a[0] = 0x11
     *   a[1] = 0x22
     *   a[2] = 0x33
     *   a[3] = 0x44
     *   a[4] = 0x55
     *   a[5] = 0x66
     *   a[6] = 0x77
     *   a[7] = 0x88
     * </pre>
     *
     * <p>В данном проекте метод используется для установки счётчика блока
     * в массив {@code tweakBytes} для алгоритма Threefish-1024
     * Первые 8 байт tweak содержат номер блока, вторые 8 байт - нули
     *
     * @param a - Массив байт, в который будет записано значение
     * @param v - Значение типа {@code long}, которое нужно разложить на 8 байт в Big-Endian порядке
     * @noinspection NumericCastThatLosesPrecision
     */
    private static void putLongBE(byte[] a, long v) {
        a[0] = (byte) (v >>> 56);
        a[1] = (byte) (v >>> 48);
        a[2] = (byte) (v >>> 40);
        a[3] = (byte) (v >>> 32);
        a[4] = (byte) (v >>> 24);
        a[5] = (byte) (v >>> 16);
        a[6] = (byte) (v >>> 8);
        a[7] = (byte) (v);
    }
}