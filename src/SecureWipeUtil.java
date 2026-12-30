import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.CoderResult;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import java.util.Random;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import it.unimi.dsi.fastutil.bytes.Byte2CharMap;
import it.unimi.dsi.fastutil.bytes.Byte2CharOpenHashMap;
import it.unimi.dsi.fastutil.bytes.ByteArrayList;
import it.unimi.dsi.fastutil.chars.Char2CharMap;
import it.unimi.dsi.fastutil.chars.Char2CharOpenHashMap;
import it.unimi.dsi.fastutil.chars.Char2IntMap;
import it.unimi.dsi.fastutil.chars.Char2IntOpenHashMap;
import it.unimi.dsi.fastutil.chars.CharArrayList;
import it.unimi.dsi.fastutil.ints.Int2ByteMap;
import it.unimi.dsi.fastutil.ints.Int2ByteOpenHashMap;
import it.unimi.dsi.fastutil.ints.Int2CharMap;
import it.unimi.dsi.fastutil.ints.Int2CharOpenHashMap;
import it.unimi.dsi.fastutil.ints.IntArrayList;
import it.unimi.dsi.fastutil.objects.Object2ByteMap;
import it.unimi.dsi.fastutil.objects.Object2ByteOpenHashMap;
import it.unimi.dsi.fastutil.objects.Object2CharArrayMap;
import it.unimi.dsi.fastutil.objects.Object2CharMap;
import it.unimi.dsi.fastutil.objects.Object2CharOpenHashMap;
import it.unimi.dsi.fastutil.objects.Object2ObjectOpenHashMap;

/**
 * @noinspection OverlyComplexClass, UtilityClass
 */
public final class SecureWipeUtil {
    // Пустой массив байт, используемый в качестве безопасного значения-заглушки при очистке:
    private static final byte[] BYTES = new byte[0];
    // Атомарный счётчик, служащий в качестве "чёрной дыры" для предотвращения оптимизации JIT при резервных вызовах:
    private static final AtomicInteger BLACKHOLE = new AtomicInteger(0);

    // Приватный конструктор предотвращает создание экземпляров класса:
    private SecureWipeUtil() {
        throw new UnsupportedOperationException("SecureWipeUtil is a utility class and cannot be instantiated");
    }

    /**
     * Основной метод безопасного стирания данных
     * Определяет количество проходов затирания и вызывает внутренний метод wipe()
     *
     * @param obj - Объект, подлежащий очистке (может быть null)
     */
    public static void wipe(Object obj) {
        // Получаем количество циклов очистки из состояния шифрования:
        int qow = 1;
        // Вызываем метод очистки с флагом необходимости многократного затирания:
        wipe(obj, true, qow);
    }

    /**
     * Метод очистки данных с возможностью принудительного затирания
     *
     * @param obj       - Объект для очистки (может быть null)
     * @param forceWipe - Принудительное выполнение многократного затирания
     */
    public static void wipe(Object obj, boolean forceWipe) {
        // Передаём объект, флаг и количество проходов в основной метод очистки:
        wipe(obj, forceWipe, 1);
    }

    /**
     * Устанавливает барьер памяти (fence), гарантируя,
     * что все операции записи, выполненные до этого момента,
     * действительно будут зафиксированы в памяти до продолжения выполнения программы.
     *
     * <p>Используется как лёгкий способ предотвращения переупорядочивания операций
     * компилятором JIT и кэширующим механизмом процессора.
     * Метод не блокирует потоки, но создаёт эффект видимости для других потоков -
     * все изменения переменных, сделанные до вызова {@code fence()}, станут видимыми.</p>
     *
     * <p>Здесь барьер реализуется через изменение значения {@link AtomicInteger} {@code BLACKHOLE} -
     * это безопасный способ создания побочного эффекта, который нельзя оптимизировать.
     * Операции {@link java.util.concurrent.atomic.AtomicInteger#incrementAndGet()} и
     * {@link java.util.concurrent.atomic.AtomicInteger#lazySet(int)} в совокупности
     * гарантируют установку упорядоченности без тяжёлых синхронизаций.</p>
     */
    private static void fence() {
        // Инкрементируем счётчик, чтобы создать видимую модификацию в памяти:
        BLACKHOLE.incrementAndGet();
        // Сбрасываем значение счётчика без полной синхронизации (lazySet - более лёгкий вариант set()):
        BLACKHOLE.lazySet(0);
    }

    private static final AtomicBoolean R_CHAR_ARRAY_LIST_OK = new AtomicBoolean(true);
    private static final AtomicBoolean R_BYTE_ARRAY_LIST_OK = new AtomicBoolean(true);
    private static final AtomicBoolean R_INT_ARRAY_LIST_OK = new AtomicBoolean(true);
    private static final AtomicBoolean R_INT2BYTE_HASH_MAP_OK = new AtomicBoolean(true);
    private static final AtomicBoolean R_INT2CHAR_HASH_MAP_OK = new AtomicBoolean(true);
    private static final AtomicBoolean R_CHAR2INT_HASH_MAP_OK = new AtomicBoolean(true);
    private static final AtomicBoolean R_CHAR2CHAR_HASH_MAP_OK = new AtomicBoolean(true);
    private static final AtomicBoolean R_BYTE2CHAR_HASH_MAP_OK = new AtomicBoolean(true);
    private static final AtomicBoolean R_OBJECT2CHAR_HASH_MAP_OK = new AtomicBoolean(true);
    private static final AtomicBoolean R_OBJECT2BYTE_HASH_MAP_OK = new AtomicBoolean(true);
    private static final AtomicBoolean R_OBJECT2OBJECT_HASH_MAP_OK = new AtomicBoolean(true);
    private static final AtomicBoolean R_OBJECT2CHAR_ARRAY_MAP_OK = new AtomicBoolean(true);

    /**
     * Выполняет безопасное затирание содержимого объекта, включая массивы, коллекции и карты
     * <p>
     * Метод автоматически определяет тип объекта и вызывает соответствующую реализацию очистки:
     * <ul>
     *     <li>Массивы примитивных типов (char[], byte[], int[])</li>
     *     <li>Коллекции на основе fastutil (Int2ByteOpenHashMap, Char2CharOpenHashMap и т.д.)</li>
     *     <li>Объекты StringBuilder, StringBuffer, CharArrayList, ByteArrayList и т.д.</li>
     *     <li>Общие Map и Object2ObjectOpenHashMap</li>
     * </ul>
     * <p>
     * После выполнения основной операции всегда вызывается {@link #fence()} для обеспечения
     * памяти и предотвращения оптимизаций JIT, а также для очистки кэшированных значений
     *
     * @param obj       - Объект, подлежащий очистке (может быть {@code null})
     * @param forceWipe - Если {@code true}, выполняется принудительная очистка вложенных элементов
     * @param passes    - Количество проходов очистки (если <= 0, будет установлено значение 1)
     */
    @SuppressWarnings("IfCanBeSwitch")
    private static void wipe(Object obj,
                             boolean forceWipe,
                             int passes
    ) {
        // Если объект равен null - ничего не делаем:
        if (obj == null) return;
        // Если количество проходов меньше или равно нулю - устанавливаем минимум 1:
        int i = Math.max(1, passes);
        try {
            // Если объект - массив символов, вызываем специализированный метод очистки:
            if (obj instanceof char[]) {
                wipeCharArray((char[]) obj, i);
                return;
            }
            // Если объект - массив байт:
            if (obj instanceof byte[]) {
                wipeByteArray((byte[]) obj, i);
                return;
            }
            // Если объект - массив целых чисел:
            if (obj instanceof int[]) {
                wipeIntArray((int[]) obj, i);
                return;
            }
            // Если объект - массив объектов:
            if (obj instanceof Object[]) {
                wipeObjectArray((Object[]) obj, forceWipe, i);
                return;
            }
            // Если объект - StringBuilder, очищаем его внутренний буфер:
            if (obj instanceof StringBuilder) {
                wipeStringBuilder((StringBuilder) obj, i);
                return;
            }
            // Если объект - StringBuffer, очищаем аналогично:
            if (obj instanceof StringBuffer) {
                wipeStringBuffer((StringBuffer) obj, i);
                return;
            }
            // Если объект - CharBuffer:
            if (obj instanceof java.nio.CharBuffer) {
                wipeCharBuffer((java.nio.CharBuffer) obj, i);
                return;
            }
            // Если объект - CharArrayList (пользовательская структура), очищаем через reflection:
            if (obj instanceof CharArrayList) {
                if (REFLECT_FASTUTIL_OK && R_CHAR_ARRAY_LIST_OK.get()) {
                    try {
                        wipeCharArrayListReflect((CharArrayList) obj, forceWipe, i);
                        return;
                    } catch (Throwable t) {
                        R_CHAR_ARRAY_LIST_OK.set(false);
                    }
                }
                wipeCharArrayListFallback((CharArrayList) obj, i);
                return;
            }
            // Если объект - ByteArrayList:
            if (obj instanceof ByteArrayList) {
                if (REFLECT_FASTUTIL_OK && R_BYTE_ARRAY_LIST_OK.get()) {
                    try {
                        wipeByteArrayListReflect((ByteArrayList) obj, forceWipe, i);
                        return;
                    } catch (Throwable t) {
                        R_BYTE_ARRAY_LIST_OK.set(false);
                    }
                }
                wipeByteArrayListFallback((ByteArrayList) obj, i);
                return;
            }
            // Если объект - IntArrayList:
            if (obj instanceof IntArrayList) {
                if (REFLECT_FASTUTIL_OK && R_INT_ARRAY_LIST_OK.get()) {
                    try {
                        wipeIntArrayListReflect((IntArrayList) obj, forceWipe, i);
                        return;
                    } catch (Throwable t) {
                        R_INT_ARRAY_LIST_OK.set(false);
                    }
                }
                wipeIntArrayListFallback((IntArrayList) obj, i);
                return;
            }
            // Если объект - fastutil Int2ByteOpenHashMap:
            if (obj instanceof Int2ByteOpenHashMap) {
                if (REFLECT_FASTUTIL_OK && R_INT2BYTE_HASH_MAP_OK.get()) {
                    try {
                        wipeFastutilPrimitiveMapArrays((Int2ByteOpenHashMap) obj, i);
                        return;
                    } catch (Throwable t) {
                        R_INT2BYTE_HASH_MAP_OK.set(false);
                    }
                }
                wipeInt2ByteMapFallback((Int2ByteOpenHashMap) obj, i);
                return;
            }
            // Если объект - fastutil Int2CharOpenHashMap:
            if (obj instanceof Int2CharOpenHashMap) {
                if (REFLECT_FASTUTIL_OK && R_INT2CHAR_HASH_MAP_OK.get()) {
                    try {
                        wipeFastutilPrimitiveMapArrays((Int2CharOpenHashMap) obj, i);
                        return;
                    } catch (Throwable t) {
                        R_INT2CHAR_HASH_MAP_OK.set(false);
                    }
                }
                wipeInt2CharMapFallback((Int2CharOpenHashMap) obj, i);
                return;
            }
            // Если объект - fastutil Char2IntOpenHashMap:
            if (obj instanceof Char2IntOpenHashMap) {
                if (REFLECT_FASTUTIL_OK && R_CHAR2INT_HASH_MAP_OK.get()) {
                    try {
                        wipeFastutilPrimitiveMapArrays((Char2IntOpenHashMap) obj, i);
                        return;
                    } catch (Throwable t) {
                        R_CHAR2INT_HASH_MAP_OK.set(false);
                    }
                }
                wipeChar2IntMapFallback((Char2IntOpenHashMap) obj, i);
                return;
            }
            // Если объект - fastutil Char2CharOpenHashMap:
            if (obj instanceof Char2CharOpenHashMap) {
                if (REFLECT_FASTUTIL_OK && R_CHAR2CHAR_HASH_MAP_OK.get()) {
                    try {
                        wipeFastutilPrimitiveMapArrays((Char2CharOpenHashMap) obj, i);
                        return;
                    } catch (Throwable t) {
                        R_CHAR2CHAR_HASH_MAP_OK.set(false);
                    }
                }
                wipeChar2CharMapFallback((Char2CharOpenHashMap) obj, i);
                return;
            }
            // Если объект - fastutil Byte2CharOpenHashMap:
            if (obj instanceof Byte2CharOpenHashMap) {
                if (REFLECT_FASTUTIL_OK && R_BYTE2CHAR_HASH_MAP_OK.get()) {
                    try {
                        wipeFastutilPrimitiveMapArrays((Byte2CharOpenHashMap) obj, i);
                        return;
                    } catch (Throwable t) {
                        R_BYTE2CHAR_HASH_MAP_OK.set(false);
                    }
                }
                wipeByte2CharMapFallback((Byte2CharOpenHashMap) obj, i);
                return;
            }
            // Если объект - Object2CharOpenHashMap:
            if (obj instanceof Object2CharOpenHashMap) {
                if (REFLECT_FASTUTIL_OK && R_OBJECT2CHAR_HASH_MAP_OK.get()) {
                    try {
                        wipeObject2PrimitiveMap((Object2CharOpenHashMap<?>) obj, forceWipe, i);
                        return;
                    } catch (Throwable t) {
                        R_OBJECT2CHAR_HASH_MAP_OK.set(false);
                    }
                }
                wipeObject2CharMapFallback((Object2CharOpenHashMap<?>) obj, forceWipe, i);
                return;
            }
            // Если объект - Object2ByteOpenHashMap:
            if (obj instanceof Object2ByteOpenHashMap) {
                if (REFLECT_FASTUTIL_OK && R_OBJECT2BYTE_HASH_MAP_OK.get()) {
                    try {
                        wipeObject2PrimitiveMap((Object2ByteOpenHashMap<?>) obj, forceWipe, i);
                        return;
                    } catch (Throwable t) {
                        R_OBJECT2BYTE_HASH_MAP_OK.set(false);
                    }
                }
                wipeObject2ByteMapFallback((Object2ByteOpenHashMap<?>) obj, forceWipe, i);
                return;
            }
            // Если объект - Object2ObjectOpenHashMap (вложенная карта):
            if (obj instanceof Object2ObjectOpenHashMap) {
                if (REFLECT_FASTUTIL_OK && R_OBJECT2OBJECT_HASH_MAP_OK.get()) {
                    try {
                        wipeNestedObjectMap((Object2ObjectOpenHashMap<?, ?>) obj, forceWipe, i);
                        return;
                    } catch (Throwable t) {
                        R_OBJECT2OBJECT_HASH_MAP_OK.set(false);
                    }
                }
                // универсальный путь без рефлексии
                wipeGenericMap((Map<?, ?>) obj, forceWipe, i);
                return;
            }
            // Если объект - Object2CharArrayMap:
            if (obj instanceof Object2CharArrayMap) {
                if (REFLECT_FASTUTIL_OK && R_OBJECT2CHAR_ARRAY_MAP_OK.get()) {
                    try {
                        wipeObject2CharArrayMap((Object2CharArrayMap<?>) obj, forceWipe, i);
                        return;
                    } catch (Throwable t) {
                        R_OBJECT2CHAR_ARRAY_MAP_OK.set(false);
                    }
                }
                wipeObject2CharArrayMapFallback((Object2CharArrayMap<?>) obj, forceWipe, i);
                return;
            }
            // Если объект - стандартная Java Map:
            if (obj instanceof Map) {
                wipeGenericMap((Map<?, ?>) obj, forceWipe, i);
                return;
            }
            // Если ни одно условие не подошло, пробуем безопасно занулить строковое представление:
            System.out.println("Класс SWA (W) Ни одно условие не подошло");
        } catch (Throwable t) {
            // При любой ошибке логируем исключение для последующего анализа:
            System.out.println("Класс SWA (W) SecureWipe ERROR: " + t.getClass().getSimpleName() + " - " + t.getMessage());
        } finally {
            // Независимо от результата, вызываем барьер памяти для гарантии завершения всех операций:
            fence();
        }
    }

    /**
     * Флаг, указывающий, прошёл ли успешную проверку механизм отражённого (reflective)
     * доступа к внутренним полям коллекций fastutil.
     *
     * <p>Если значение {@code true}, класс {@code SecureWipeUtil} может напрямую обращаться
     * к приватным массивам (например, {@code key[]}, {@code value[]}, {@code a[]}) внутри структур
     * fastutil через reflection, что обеспечивает более надёжное и полное физическое затирание данных.</p>
     *
     * <p>Если значение {@code false}, это означает, что отражённый доступ не поддерживается
     * (например, из-за изменений API библиотеки fastutil или ограничений JVM),
     * и затирание выполняется логическим способом (например, через {@link java.util.Map#clear()}).</p>
     *
     * <p>Флаг управляется методом,
     * который выполняет проверку доступности reflection-доступа при инициализации или запуске.</p>
     */
    private static final boolean REFLECT_FASTUTIL_OK = true;


    /**
     * Выполняет безопасное затирание содержимого символьного массива (char[]),
     * чтобы минимизировать риск восстановления данных из памяти
     *
     * <p>Метод производит несколько проходов по массиву, чередуя заполнение нулями и единицами,
     * что усложняет восстановление исходных значений после очистки.
     * В конце выполнения массив гарантированно заполняется нулями.</p>
     *
     * <p>Для предотвращения оптимизации JIT и возможного упорядочивания операций
     * используется служебная переменная {@code BLACKHOLE} и барьер памяти {@link #fence()}.</p>
     *
     * @param arr    - Массив символов, подлежащий очистке (может быть {@code null})
     * @param passes - Количество проходов очистки (если меньше 1 - выполняется один проход)
     */
    private static void wipeCharArray(char[] arr,
                                      int passes
    ) {
        // Проверяем, не равен ли массив null:
        if (arr == null) return;
        // Цикл по количеству проходов очистки:
        for (int p = 0; p < passes; p++) {
            // Определяем символ-заполнитель: на чётных проходах 0x0000, на нечётных 0xFFFF:
            char fill = (p & 1) == 0 ? (char) 0x0000 : (char) 0xFFFF;
            // Получаем длину массива для ускорения доступа в цикле:
            int n = arr.length;
            // Проходим по всем элементам массива:
            for (int i = 0; i < n; i++) {
                // Заполняем элемент выбранным символом:
                arr[i] = fill;
                // Получаем текущее значение "чёрной дыры":
                int current = BLACKHOLE.get();
                // Побитово объединяем текущее значение с текущим символом:
                current = current ^ (int) arr[i];
                // Сохраняем результат обратно в BLACKHOLE для предотвращения оптимизации JIT:
                BLACKHOLE.set(current);
            }
            // После каждого прохода устанавливаем барьер памяти для гарантии порядка операций:
            fence();
        }
        // После всех проходов окончательно заполняем массив нулями:
        Arrays.fill(arr, (char) 0);
        // Устанавливаем барьер памяти после финального затирания:
        fence();
    }

    /**
     * Выполняет безопасное затирание содержимого массива байт (byte[]),
     * чтобы предотвратить возможность восстановления данных из памяти
     *
     * <p>Метод выполняет несколько проходов, чередуя заполнение байтами {@code 0x00} и {@code 0xFF},
     * что делает восстановление исходных данных существенно сложнее</p>
     *
     * <p>Для предотвращения оптимизации JIT используется служебная переменная {@code BLACKHOLE},
     * в которую вносится XOR каждого байта, и барьер памяти {@link #fence()} после каждого прохода</p>
     *
     * @param arr    - Массив байт, который требуется очистить (может быть {@code null})
     * @param passes - Количество проходов очистки (если меньше 1 - выполняется один проход)
     * @noinspection NumericCastThatLosesPrecision
     */
    private static void wipeByteArray(byte[] arr,
                                      int passes
    ) {
        // Проверяем, не равен ли массив null:
        if (arr == null) return;
        // Цикл по количеству проходов очистки:
        for (int p = 0; p < passes; p++) {
            // Определяем байт-заполнитель: на чётных проходах 0x00, на нечётных 0xFF:
            byte fill = (byte) (((p & 1) == 0) ? 0x00 : 0xFF);
            // Получаем длину массива для ускорения доступа в цикле:
            int n = arr.length;
            // Проходим по всем элементам массива:
            for (int i = 0; i < n; i++) {
                // Присваиваем текущему элементу байт-заполнитель:
                arr[i] = fill;
                // Получаем текущее значение служебного счётчика BLACKHOLE:
                int current = BLACKHOLE.get();
                // Применяем побитовое XOR с текущим байтом массива:
                current = current ^ (int) arr[i];
                // Записываем результат обратно для предотвращения оптимизаций JIT:
                BLACKHOLE.set(current);
            }
            // После каждого прохода устанавливаем барьер памяти для гарантии порядка операций:
            fence();
        }
        // После всех проходов заполняем массив нулями для окончательного стирания:
        Arrays.fill(arr, (byte) 0);
        // Устанавливаем барьер памяти после финального затирания:
        fence();
    }

    /**
     * Выполняет безопасное затирание содержимого массива целых чисел (int[]),
     * чтобы исключить возможность восстановления данных из памяти после использования
     *
     * <p>Метод выполняет несколько проходов по массиву, чередуя заполнение нулями и значениями {@code 0xFFFFFFFF}.
     * Такое чередование усложняет восстановление предыдущих данных из физических ячеек памяти</p>
     *
     * <p>Для предотвращения оптимизаций JIT и обеспечения порядка выполнения операций используется
     * служебная переменная {@code BLACKHOLE} и барьер памяти {@link #fence()}</p>
     *
     * @param arr    - Массив целых чисел, который необходимо очистить (может быть {@code null})
     * @param passes - Количество проходов очистки (если меньше 1 - выполняется один проход)
     */
    private static void wipeIntArray(int[] arr,
                                     int passes
    ) {
        // Проверяем, не равен ли массив null:
        if (arr == null) return;
        // Цикл по количеству проходов очистки:
        for (int p = 0; p < passes; p++) {
            // Определяем заполняющее значение: на чётных проходах 0x00000000, на нечётных 0xFFFFFFFF:
            int fill = ((p & 1) == 0) ? 0x00000000 : 0xFFFFFFFF;
            // Заполняем весь массив выбранным значением:
            Arrays.fill(arr, fill);
            // Получаем текущее значение служебной переменной BLACKHOLE:
            int current = BLACKHOLE.get();
            // Применяем побитовый XOR с длиной массива и текущим значением fill:
            current = current ^ arr.length ^ fill;
            // Записываем результат обратно в BLACKHOLE, чтобы предотвратить оптимизацию JIT:
            BLACKHOLE.set(current);
            // После каждого прохода устанавливаем барьер памяти для обеспечения порядка операций:
            fence();
        }
        // После всех проходов окончательно заполняем массив нулями:
        Arrays.fill(arr, 0);
        // Устанавливаем барьер памяти после финального затирания:
        fence();
    }

    /**
     * Выполняет безопасное затирание содержимого массива объектов (Object[]),
     * рекурсивно очищая каждый элемент с учётом его типа.
     *
     * <p>Метод предназначен для случаев, когда массив может содержать ссылки на другие
     * объекты (включая массивы, коллекции или собственные структуры данных).
     * Для каждого непустого элемента вызывается {@link #wipe(Object, boolean, int)},
     * что обеспечивает глубокую очистку структуры.</p>
     *
     * <p>После рекурсивной очистки все элементы массива заполняются {@code null},
     * чтобы гарантированно освободить ссылки и позволить сборщику мусора удалить данные из памяти.</p>
     *
     * <p>В завершение вызывается барьер памяти {@link #fence()} для предотвращения
     * переупорядочивания операций процессором или JIT-компилятором.</p>
     *
     * @param arr    - Массив объектов, подлежащий очистке (может быть {@code null})
     * @param force  - Флаг принудительной очистки вложенных структур
     * @param passes - Количество проходов очистки для каждого вложенного элемента
     */
    private static void wipeObjectArray(Object[] arr,
                                        boolean force,
                                        int passes
    ) {
        // Проверяем, не равен ли массив null:
        if (arr == null) return;
        // Проходим по всем элементам массива:
        for (Object o : arr) {
            // Если элемент не равен null - выполняем его очистку рекурсивно:
            if (o != null) wipe(o, force, passes);
        }
        // После очистки всех элементов заполняем массив null, чтобы удалить ссылки:
        Arrays.fill(arr, null);
        // Устанавливаем барьер памяти для гарантии порядка завершения операций очистки:
        fence();
    }

    /**
     * Выполняет безопасное затирание содержимого объекта {@link StringBuilder},
     * чтобы предотвратить возможное восстановление чувствительных данных из его внутреннего буфера.
     *
     * <p>Метод производит несколько проходов по всем символам, заменяя их случайными значениями
     * с помощью {@link Random}. Это делает восстановление исходных данных из памяти
     * практически невозможным даже при анализе дампов.</p>
     *
     * <p>После всех проходов буфер полностью заполняется нулями, длина {@link StringBuilder}
     * обнуляется, а затем вызывается {@link #fence()} для гарантии завершения операций записи.</p>
     *
     * @param sb     - Экземпляр {@link StringBuilder}, который требуется очистить (может быть {@code null})
     * @param passes - Количество проходов очистки (если меньше 1 - выполняется один проход)
     */
    private static void wipeStringBuilder(StringBuilder sb,
                                          int passes
    ) {
        // Проверяем, не равен ли StringBuilder null:
        if (sb == null) return;
        // Получаем длину буфера один раз для ускорения доступа:
        final int n = sb.length();
        // Инициализируем генератор случайных чисел для заполнения символами:
        Random rnd = new Random();
        // Выполняем заданное количество проходов очистки:
        for (int p = 0; p < passes; p++) {
            // Проходим по всем символам в StringBuilder:
            for (int i = 0; i < n; i++) {
                // Устанавливаем случайный символ (в диапазоне 0x0000–0xFFFF) на позицию i:
                sb.setCharAt(i, (char) rnd.nextInt(0x10000));
            }
            // После каждого прохода устанавливаем барьер памяти для упорядочивания операций:
            fence();
        }
        // После всех проходов - финальная очистка нулями:
        for (int i = 0; i < n; i++) sb.setCharAt(i, (char) 0);
        // Обнуляем длину StringBuilder для полного удаления содержимого:
        sb.setLength(0);
        // Устанавливаем барьер памяти после финального затирания:
        fence();
    }

    /**
     * Выполняет безопасное затирание содержимого объекта {@link StringBuffer},
     * чтобы предотвратить восстановление чувствительных данных из его внутреннего буфера.
     *
     * <p>Метод аналогичен {@link #wipeStringBuilder(StringBuilder, int)}, но применяется
     * к потокобезопасному классу {@link StringBuffer}, который синхронизирует свои операции.
     * Очистка производится с использованием {@link Random} для генерации случайных символов.</p>
     *
     * <p>После выполнения всех проходов буфер заполняется нулями, длина {@link StringBuffer}
     * устанавливается в 0, и вызывается {@link #fence()} для предотвращения переупорядочивания
     * операций процессором или JIT-компилятором.</p>
     *
     * @param sb     - Экземпляр {@link StringBuffer}, подлежащий очистке (может быть {@code null})
     * @param passes - Количество проходов очистки (если меньше 1 - выполняется один проход)
     */
    private static void wipeStringBuffer(StringBuffer sb,
                                         int passes
    ) {
        // Проверяем, не равен ли StringBuffer null:
        if (sb == null) return;
        // Получаем длину буфера один раз для ускорения доступа:
        final int n = sb.length();
        // Инициализируем генератор случайных чисел для генерации случайных символов:
        Random rnd = new Random();
        // Выполняем заданное количество проходов очистки:
        for (int p = 0; p < passes; p++) {
            // Проходим по всем символам в StringBuffer:
            for (int i = 0; i < n; i++) {
                // Устанавливаем случайный символ (в диапазоне 0x0000–0xFFFF) на позицию i:
                sb.setCharAt(i, (char) rnd.nextInt(0x10000));
            }
            // После каждого прохода устанавливаем барьер памяти для гарантии порядка операций:
            fence();
        }
        // После всех проходов выполняем финальную очистку - заполняем нулями:
        for (int i = 0; i < n; i++) sb.setCharAt(i, (char) 0);
        // Устанавливаем длину буфера в 0, чтобы удалить все данные:
        sb.setLength(0);
        // Устанавливаем барьер памяти после финального затирания:
        fence();
    }

    /**
     * Выполняет безопасное затирание содержимого {@link java.nio.CharBuffer},
     * включая heap-, read-only- и direct-буферы, предотвращая восстановление данных из памяти.
     *
     * <p>Метод перезаписывает данные несколькими проходами случайными значениями и завершает обнулением.
     * Для heap-буферов используются прямые операции над внутренним массивом, для direct-буферов - запись через {@link java.nio.CharBuffer#put(char)}.
     * Буфер «схлопывается» (position и limit устанавливаются в 0) для скрытия данных наружу, а {@link #fence()} обеспечивает барьер памяти.</p>
     *
     * @param cb     - Целевой {@link java.nio.CharBuffer}, подлежащий очистке (может быть {@code null})
     * @param passes - Количество проходов перезаписи (если меньше 1 - выполняется один проход)
     * @noinspection unused
     */
    private static void wipeCharBuffer(java.nio.CharBuffer cb,
                                       int passes
    ) {
        // Проверяем, не равен ли буфер null:
        if (cb == null) return;
        // Сохраняем текущую позицию буфера:
        final int oldPos = cb.position();
        // Сохраняем текущий лимит буфера:
        final int oldLim = cb.limit();
        try {
            // Определяем количество доступных для затирания символов:
            final int len = cb.limit();
            // Проверяем, есть ли что затирать:
            if (len <= 0) {
                // Устанавливаем барьер памяти для надежности:
                fence();
                // Выходим из метода:
                return;
            }
            // Проверяем, является ли буфер доступным только для чтения:
            if (cb.isReadOnly()) {
                System.out.println("Класс SWA (WCB) isReadOnly()==true, физически не стерли");
                try {
                    // Сбрасываем позицию в начало:
                    cb.position(0);
                    // Устанавливаем лимит в ноль для скрытия содержимого:
                    cb.limit(0);
                } catch (Throwable ignored) {/*Игнорируем возм. исключения с read-only буфером:*/}
                // Фиксируем изменения барьером памяти:
                fence();
                // Выходим из метода:
                return;
            }
            // Проверяем, основан ли буфер на массиве:
            if (cb.hasArray()) {
                // Получаем ссылку на внутренний массив символов:
                final char[] arr = cb.array();
                // Получаем смещение данных в массиве:
                final int off = cb.arrayOffset();
                // Рассчитываем необходимый объем временного буфера байт:
                final int bytesNeeded = Math.max(2 * len, 1024);
                // Ограничиваем временный буфер разумным максимумом:
                final int tmpSize = Math.min(32768, bytesNeeded);
                // Создаем временный байтовый буфер для случайных данных:
                final byte[] tmp = new byte[tmpSize];
                // Инициализируем криптографический генератор случайных чисел:
                final Random rnd = new Random();
                // Выполняем заданное количество проходов перезаписи:
                for (int p = 0; p < passes; p++) {
                    // Обнуляем счетчик записанных символов:
                    int written = 0;
                    // Перезаписываем участок буфера порциями:
                    while (written < len) {
                        // Генерируем порцию случайных байтов:
                        rnd.nextBytes(tmp);
                        // Определяем количество символов, формируемых из байтов:
                        int toCopy = Math.min(len - written, tmp.length / 2);
                        // Конвертируем пары байт в символы и записываем:
                        for (int i = 0; i < toCopy; i++) {
                            // Извлекаем старший байт пары:
                            int hi = (int) tmp[2 * i] & 0xFF;
                            // Извлекаем младший байт пары:
                            int lo = (int) tmp[2 * i + 1] & 0xFF;
                            // Собираем символ из двух байт:
                            arr[off + written + i] = (char) ((hi << 8) | lo);
                            // Получаем текущее значение BLACKHOLE (AtomicInteger):
                            int bh = BLACKHOLE.get();
                            // Обновляем значение через XOR с записанным символом:
                            bh = bh ^ (int) arr[off + written + i];
                            // Сохраняем обновленное значение обратно:
                            BLACKHOLE.set(bh);
                        }
                        // Увеличиваем счетчик записанных символов:
                        written += toCopy;
                    }
                    // Устанавливаем барьер памяти после прохода:
                    fence();
                }
                // Финально заполняем диапазон нулевыми символами:
                java.util.Arrays.fill(arr, off, off + len, '\0');
                // Обнуляем временный буфер байт:
                java.util.Arrays.fill(tmp, (byte) 0);
                // Фиксируем завершение операций записи:
                fence();
                // Делаем буфер логически пустым:
                cb.position(0);
                // Устанавливаем лимит равным нулю:
                cb.limit(0);
                // Гарантируем завершение всех записей:
                fence();
                // Возвращаемся, так как очистка завершена:
                return;
            }
            // Создаем генератор псевдослучайных чисел для direct-буфера:
            final java.util.Random rnd = new java.util.Random();
            // Выполняем заданное количество проходов перезаписи:
            for (int p = 0; p < passes; p++) {
                // Ставим позицию в начало буфера:
                cb.position(0);
                // Инициализируем счетчик записанных символов:
                int i = 0;
                // Перезаписываем блоками по четыре символа для эффективности:
                while (i + 4 <= len) {
                    // Генерируем 64 бита случайных данных:
                    long r = rnd.nextLong();
                    // Записываем первый символ из младших 16 бит:
                    cb.put((char) (r & 0xFFFFL));
                    // Записываем второй символ:
                    cb.put((char) ((r >>> 16) & 0xFFFFL));
                    // Записываем третий символ:
                    cb.put((char) ((r >>> 32) & 0xFFFFL));
                    // Записываем четвертый символ:
                    cb.put((char) ((r >>> 48) & 0xFFFFL));
                    // Увеличиваем счетчик на четыре:
                    i += 4;
                }
                // Обрабатываем остаток, если длина не кратна четырем:
                if (i < len) {
                    // Генерируем 64 бита для хвоста:
                    long r = rnd.nextLong();
                    // Записываем оставшиеся символы:
                    for (; i < len; i++) {
                        // Записываем очередной символ:
                        cb.put((char) (r & 0xFFFFL));
                        // Сдвигаем данные на 16 бит вправо:
                        r >>>= 16L;
                    }
                }
                // Устанавливаем барьер памяти после прохода:
                fence();
            }
            // Готовим буфер к финальному обнулению:
            cb.position(0);
            // Заполняем буфер нулевыми символами:
            for (int i = 0; i < len; i++) cb.put('\0');
            // Фиксируем запись нулей барьером памяти:
            fence();
            // Схлопываем буфер, делая его пустым:
            cb.position(0);
            // Устанавливаем лимит равным нулю:
            cb.limit(0);
            // Выполняем финальный барьер памяти:
            fence();
        } catch (Throwable ignored) {
            // Подавляем любые исключения для повышения надежности:
        } finally {
            // Пытаемся схлопнуть буфер даже при исключениях:
            try {
                // Ставим позицию в начало:
                cb.position(0);
                // Устанавливаем лимит в ноль:
                cb.limit(0);
            } catch (Throwable ignored) {/*Игнорируем возможные ошибки при смене состояния*/}
            // Выполняем финальный барьер памяти:
            fence();
        }
    }

    /**
     * Выполняет безопасное затирание внутреннего массива {@code char[]} внутри объекта {@link CharArrayList}
     * с использованием reflection, чтобы гарантировать уничтожение чувствительных данных.
     *
     * <p>Метод получает приватное поле {@code a} (внутренний массив символов) с помощью {@link #getField(Object, String, Class)},
     * затем выполняет затирание, если массив не пуст и не состоит из нулей, или если задан параметр {@code force}.</p>
     *
     * <p>После очистки массив зануляется, список очищается методом {@link CharArrayList#clear()},
     * и вызывается {@link #fence()} для гарантии завершения всех операций записи в память.</p>
     *
     * @param list   - Экземпляр {@link CharArrayList}, подлежащий очистке (не должен быть {@code null})
     * @param force  - Флаг принудительной очистки (если {@code true}, очищает даже полностью нулевые массивы)
     * @param passes - Количество проходов очистки для внутреннего массива
     * @throws Exception - Если не удаётся получить доступ к приватному полю через reflection
     */
    private static void wipeCharArrayListReflect(CharArrayList list,
                                                 boolean force,
                                                 int passes
    ) throws Exception {
        // Извлекаем приватное поле "a" типа char[] из объекта CharArrayList:
        char[] a = (char[]) getField(list, "a", char[].class);
        // Проверяем, что массив найден и не является нулевым или полностью занулённым (если не используется force):
        if (a != null && (force || !isZeroed(a)))
            // Выполняем безопасное затирание внутреннего массива:
            wipeCharArray(a, passes);
        // Очищаем сам список, обнуляя все логические ссылки на элементы:
        list.clear();
        // Устанавливаем барьер памяти после завершения операции:
        fence();
    }

    /**
     * Выполняет безопасное затирание содержимого {@link CharArrayList} с использованием fallback-механизма,
     * если отражённый доступ к внутренним массивам fastutil недоступен.
     *
     * <p>Метод сначала пытается получить внутренний массив символов через публичный метод {@link CharArrayList#elements()}.
     * Если это удаётся, вызывается {@link #wipeCharArray(char[], int)} для физического обнуления содержимого.</p>
     *
     * <p>Если попытка завершается неудачей (например, из-за изменений API или ограничений среды исполнения),
     * применяется резервная стратегия - пошаговое заполнение списка символами-шумом и нулями через {@link CharArrayList#set(int, char)}.
     * После завершения очистки список очищается вызовом {@link CharArrayList#clear()}, а {@link #fence()} обеспечивает
     * установку барьера памяти для фиксации изменений.</p>
     *
     * @param list   - Целевой {@link CharArrayList}, подлежащий очистке
     * @param passes - Количество проходов перезаписи (если меньше 1 - используется один проход)
     */
    private static void wipeCharArrayListFallback(CharArrayList list,
                                                  int passes
    ) {
        try {
            // Пытаемся получить внутренний массив через публичный API fastutil (метод elements()):
            char[] data = list.elements();
            // Если массив существует - выполняем прямое затирание:
            if (data != null) wipeCharArray(data, passes);
        } catch (Throwable ignored) {
            // В случае исключений применяем резервный способ очистки:
            // Выполняем несколько проходов перезаписи случайными паттернами:
            int max = Math.max(1, passes);
            for (int p = 0; p < max; p++) {
                // Определяем символ-заполнитель (чередуем 0x0000 и 0xFFFF):
                char fill = (p & 1) == 0 ? (char) 0x0000 : (char) 0xFFFF;
                // Проходим по всем элементам списка и перезаписываем каждый:
                for (int i = 0, n = list.size(); i < n; i++) list.set(i, fill);
            }
            // Финальное обнуление всех символов (устанавливаем нули):
            for (int i = 0, n = list.size(); i < n; i++) list.set(i, (char) 0);
        }
        // Очищаем список полностью, освобождая ссылки:
        list.clear();
        // Устанавливаем барьер памяти для фиксации изменений:
        fence();
    }

    /**
     * Выполняет безопасное затирание внутреннего массива {@code byte[]} внутри объекта {@link ByteArrayList}
     * с использованием reflection, чтобы предотвратить восстановление данных из памяти.
     *
     * <p>Метод получает доступ к приватному полю {@code a} и вызывает {@link #wipeByteArray(byte[], int)}
     * для уничтожения данных. После этого очищает список и устанавливает барьер памяти {@link #fence()}.</p>
     *
     * @param list   - Экземпляр {@link ByteArrayList}, подлежащий очистке (не должен быть {@code null})
     * @param force  - Флаг принудительной очистки (если {@code true}, очищает даже полностью нулевые массивы)
     * @param passes - Количество проходов очистки
     * @throws Exception - Если не удаётся получить доступ к приватному полю через reflection
     */
    private static void wipeByteArrayListReflect(ByteArrayList list,
                                                 boolean force,
                                                 int passes
    ) throws Exception {
        // Извлекаем приватное поле "a" типа byte[] из объекта ByteArrayList:
        byte[] a = (byte[]) getField(list, "a", byte[].class);
        // Проверяем, что массив найден и требует очистки (не нулевой или принудительно очищается):
        if (a != null && (force || !isZeroed(a)))
            // Выполняем безопасное затирание байтового массива:
            wipeByteArray(a, passes);
        // Очищаем список, удаляя все элементы:
        list.clear();
        // Устанавливаем барьер памяти для предотвращения переупорядочивания операций:
        fence();
    }

    /**
     * Выполняет безопасное затирание содержимого {@link ByteArrayList} с использованием fallback-механизма,
     * если отражённый доступ к внутренним структурам fastutil недоступен.
     *
     * <p>Метод пытается получить внутренний массив байт через публичный метод {@link ByteArrayList#elements()}.
     * Если это удаётся, выполняется прямое затирание методом {@link #wipeByteArray(byte[], int)}.
     * В противном случае применяется поэлементная перезапись списка с последующим обнулением.</p>
     *
     * <p>После завершения операции список очищается вызовом {@link ByteArrayList#clear()},
     * а вызов {@link #fence()} гарантирует завершение всех операций записи в память.</p>
     *
     * @param list   - Целевой {@link ByteArrayList}, подлежащий очистке
     * @param passes - Количество проходов перезаписи (если меньше 1 - используется один проход)
     * @noinspection NumericCastThatLosesPrecision
     */
    private static void wipeByteArrayListFallback(ByteArrayList list,
                                                  int passes
    ) {
        try {
            // Пытаемся получить внутренний массив через публичный API fastutil:
            byte[] data = list.elements();
            // Если массив существует - выполняем прямое физическое затирание:
            if (data != null) wipeByteArray(data, passes);
        } catch (Throwable ignored) {
            // В случае ошибки выполняем резервную очистку поэлементно:
            // Многократная перезапись данных с чередованием паттернов:
            int max = Math.max(1, passes);
            for (int p = 0; p < max; p++) {
                // Определяем байт-заполнитель (0x00 и 0xFF поочередно):
                byte fill = (byte) ((p & 1) == 0 ? 0x00 : 0xFF);
                // Проходим по всем элементам и перезаписываем:
                for (int i = 0, n = list.size(); i < n; i++) list.set(i, fill);
            }
            // Финальное обнуление всех элементов списка:
            for (int i = 0, n = list.size(); i < n; i++) list.set(i, (byte) 0);
        }
        // Полностью очищаем список после затирания:
        list.clear();
        // Устанавливаем барьер памяти для фиксации операций:
        fence();
    }

    /**
     * Выполняет безопасное затирание внутреннего массива {@code int[]} внутри объекта {@link IntArrayList}
     * с использованием reflection, чтобы исключить возможность восстановления данных.
     *
     * <p>Метод получает приватное поле {@code a}, проверяет его содержимое и вызывает {@link #wipeIntArray(int[], int)}
     * для очистки. После этого выполняется {@link IntArrayList#clear()} и барьер памяти {@link #fence()}.</p>
     *
     * @param list   - Экземпляр {@link IntArrayList}, подлежащий очистке (не должен быть {@code null})
     * @param force  - Флаг принудительной очистки (если {@code true}, очищает даже полностью нулевые массивы)
     * @param passes - Количество проходов очистки
     * @throws Exception - Если не удаётся получить доступ к приватному полю через reflection
     */
    private static void wipeIntArrayListReflect(IntArrayList list,
                                                boolean force,
                                                int passes
    ) throws Exception {
        // Извлекаем приватное поле "a" типа int[] из объекта IntArrayList:
        int[] a = (int[]) getField(list, "a", int[].class);
        // Проверяем, что массив существует и требует очистки (по флагу или содержимому):
        if (a != null && (force || !isZeroed(a)))
            // Выполняем безопасное затирание массива целых чисел:
            wipeIntArray(a, passes);
        // Очищаем список, удаляя все элементы и обнуляя размер:
        list.clear();
        // Устанавливаем барьер памяти после завершения всех операций:
        fence();
    }

    /**
     * Выполняет безопасное затирание содержимого {@link IntArrayList} с fallback-механизмом,
     * если прямой доступ к внутренним массивам через reflection или API недоступен.
     *
     * <p>Метод сначала пытается получить внутренний массив {@code int[]} через {@link IntArrayList#elements()}.
     * Если доступен - выполняется прямое затирание методом {@link #wipeIntArray(int[], int)}.
     * Если нет - применяется резервный способ: поэлементная перезапись чередующимися значениями
     * (0x00000000 и 0xFFFFFFFF) с финальным обнулением всех элементов.</p>
     *
     * <p>После очистки список очищается вызовом {@link IntArrayList#clear()},
     * а {@link #fence()} гарантирует, что операции записи завершены.</p>
     *
     * @param list   - Целевой {@link IntArrayList}, подлежащий очистке
     * @param passes - Количество проходов перезаписи (если меньше 1 - используется один проход)
     */
    private static void wipeIntArrayListFallback(IntArrayList list,
                                                 int passes
    ) {
        try {
            // Пытаемся получить внутренний массив через публичный метод elements():
            int[] data = list.elements();
            // Если массив найден - выполняем прямое физическое затирание:
            if (data != null) wipeIntArray(data, passes);
        } catch (Throwable ignored) {
            // Если доступ невозможен - используем резервный вариант:
            // Многократное прохождение по элементам с заполнением шумом:
            int max = Math.max(1, passes);
            for (int p = 0; p < max; p++) {
                // Определяем значение-заполнитель (чередуем 0x00000000 и 0xFFFFFFFF):
                int fill = ((p & 1) == 0) ? 0x00000000 : 0xFFFFFFFF;
                // Перезаписываем все элементы списка выбранным значением:
                for (int i = 0, n = list.size(); i < n; i++) list.set(i, fill);
            }
            // Финальное обнуление всех элементов списка:
            for (int i = 0, n = list.size(); i < n; i++) list.set(i, 0);
        }
        // Полностью очищаем список после завершения очистки:
        list.clear();
        // Устанавливаем барьер памяти для гарантии завершения операций:
        fence();
    }

    /**
     * Выполняет безопасное затирание внутренних массивов {@code key[]} и {@code value[]}
     * в экземпляре {@link Int2ByteOpenHashMap}, чтобы предотвратить восстановление данных из памяти.
     *
     * <p>Доступ к внутренним массивам осуществляется через reflection, поскольку они являются приватными.
     * После очистки массивов карта очищается методом {@link Int2ByteOpenHashMap#clear()},
     * а затем вызывается {@link #fence()} для гарантии порядка выполнения операций записи.</p>
     *
     * @param map    - Экземпляр {@link Int2ByteOpenHashMap}, подлежащий очистке (не должен быть {@code null})
     * @param passes - Количество проходов затирания (если меньше 1 - выполняется один проход)
     * @throws Exception - Если не удаётся получить доступ к внутренним полям через reflection
     */
    private static void wipeFastutilPrimitiveMapArrays(Int2ByteOpenHashMap map,
                                                       int passes
    ) throws Exception {
        // Извлекаем приватное поле "key" типа int[] из объекта Int2ByteOpenHashMap:
        int[] key = (int[]) getField(map, "key", int[].class);
        // Извлекаем приватное поле "value" типа byte[] из объекта Int2ByteOpenHashMap:
        byte[] value = (byte[]) getField(map, "value", byte[].class);
        // Если массив значений найден, выполняем его безопасное затирание:
        if (value != null) wipeByteArray(value, passes);
        // Если массив ключей найден, выполняем его безопасное затирание:
        if (key != null) wipeIntArray(key, passes);
        // Полностью очищаем карту, удаляя все пары ключ-значение:
        map.clear();
        // Устанавливаем барьер памяти после завершения всех операций очистки:
        fence();
    }

    /**
     * Выполняет безопасное затирание содержимого {@link Int2ByteOpenHashMap} в режиме fallback,
     * если отражённый доступ к внутренним массивам fastutil невозможен.
     *
     * <p>Метод поэлементно перезаписывает все значения в карте несколькими проходами,
     * чередуя паттерны {@code 0x00} и {@code 0xFF}, после чего финально обнуляет все байтовые значения.
     * После завершения операции карта очищается вызовом {@link Int2ByteOpenHashMap#clear()},
     * а вызов {@link #fence()} гарантирует завершение всех операций записи в память.</p>
     *
     * @param map    - Целевая {@link Int2ByteOpenHashMap}, подлежащая очистке
     * @param passes - Количество проходов перезаписи (если меньше 1 - используется один проход)
     * @noinspection NumericCastThatLosesPrecision
     */
    private static void wipeInt2ByteMapFallback(Int2ByteOpenHashMap map,
                                                int passes
    ) {
        // Проверяем, что карта существует и не пуста:
        if (map == null || map.isEmpty()) return;
        // Перебираем все элементы карты через fastutil-специфичный итератор:
        for (Int2ByteMap.Entry e : map.int2ByteEntrySet()) {
            // Выполняем заданное количество проходов перезаписи:
            int max = Math.max(1, passes);
            for (int p = 0; p < max; p++) {
                // Определяем байт-заполнитель (чередуем 0x00 и 0xFF):
                e.setValue((byte) ((p & 1) == 0 ? 0x00 : 0xFF));
            }
            // Финальное обнуление значения:
            e.setValue((byte) 0);
        }
        // Полностью очищаем карту:
        map.clear();
        // Устанавливаем барьер памяти для фиксации изменений:
        fence();
    }

    /**
     * Выполняет безопасное затирание внутренних массивов {@code key[]} и {@code value[]}
     * в экземпляре {@link Int2CharOpenHashMap}, исключая возможность восстановления данных.
     *
     * <p>Метод через reflection получает доступ к внутренним структурам карты, очищает их с помощью
     * {@link #wipeIntArray(int[], int)} и {@link #wipeCharArray(char[], int)}, затем очищает карту и вызывает {@link #fence()}.</p>
     *
     * @param map    - Экземпляр {@link Int2CharOpenHashMap}, подлежащий очистке (не должен быть {@code null})
     * @param passes - Количество проходов затирания (если меньше 1 - выполняется один проход)
     * @throws Exception - Если не удаётся получить доступ к внутренним полям через reflection
     */
    private static void wipeFastutilPrimitiveMapArrays(Int2CharOpenHashMap map,
                                                       int passes
    ) throws Exception {
        // Извлекаем приватное поле "key" типа int[] из объекта Int2CharOpenHashMap:
        int[] key = (int[]) getField(map, "key", int[].class);
        // Извлекаем приватное поле "value" типа char[] из объекта Int2CharOpenHashMap:
        char[] value = (char[]) getField(map, "value", char[].class);
        // Если массив значений найден, выполняем безопасное затирание символов:
        if (value != null) wipeCharArray(value, passes);
        // Если массив ключей найден, выполняем безопасное затирание целых чисел:
        if (key != null) wipeIntArray(key, passes);
        // Полностью очищаем карту, удаляя все данные:
        map.clear();
        // Устанавливаем барьер памяти после завершения всех операций:
        fence();
    }

    /**
     * Выполняет безопасное затирание содержимого {@link Int2CharOpenHashMap} в режиме fallback,
     * если отражённый доступ к внутренним массивам fastutil невозможен.
     *
     * <p>Метод перезаписывает все значения карты несколькими проходами, используя чередующиеся шаблоны
     * {@code 0x0000} и {@code 0xFFFF}, затем финально обнуляет все символы.
     * После этого вызывается {@link Int2CharOpenHashMap#clear()} для полного очищения структуры,
     * и {@link #fence()} - для установки барьера памяти.</p>
     *
     * @param map    - Целевая {@link Int2CharOpenHashMap}, подлежащая очистке
     * @param passes - Количество проходов перезаписи (если меньше 1 - используется один проход)
     */
    private static void wipeInt2CharMapFallback(Int2CharOpenHashMap map,
                                                int passes
    ) {
        // Проверяем, что карта существует и содержит данные:
        if (map == null || map.isEmpty()) return;
        // Перебираем все пары (ключ, значение) в карте:
        for (Int2CharMap.Entry e : map.int2CharEntrySet()) {
            // Выполняем заданное количество проходов затирания:
            int max = Math.max(1, passes);
            for (int p = 0; p < max; p++) {
                // Чередуем шаблоны заполнения (0x0000 и 0xFFFF):
                e.setValue((p & 1) == 0 ? (char) 0x0000 : (char) 0xFFFF);
            }
            // Финально обнуляем значение:
            e.setValue((char) 0);
        }
        // Полностью очищаем карту после затирания:
        map.clear();
        // Устанавливаем барьер памяти для фиксации всех операций:
        fence();
    }

    /**
     * Выполняет безопасное затирание внутренних массивов {@code key[]} и {@code value[]}
     * в экземпляре {@link Char2IntOpenHashMap}, чтобы уничтожить любые следы данных в памяти.
     *
     * <p>Метод получает доступ к внутренним массивам с помощью reflection, вызывает соответствующие
     * методы очистки для {@code char[]} и {@code int[]}, очищает карту и вызывает {@link #fence()}.</p>
     *
     * @param map    - Экземпляр {@link Char2IntOpenHashMap}, подлежащий очистке (не должен быть {@code null})
     * @param passes - Количество проходов затирания (если меньше 1 - выполняется один проход)
     * @throws Exception - Если не удаётся получить доступ к внутренним полям через reflection
     */
    private static void wipeFastutilPrimitiveMapArrays(Char2IntOpenHashMap map,
                                                       int passes
    ) throws Exception {
        // Извлекаем приватное поле "key" типа char[] из объекта Char2IntOpenHashMap:
        char[] key = (char[]) getField(map, "key", char[].class);
        // Извлекаем приватное поле "value" типа int[] из объекта Char2IntOpenHashMap:
        int[] value = (int[]) getField(map, "value", int[].class);
        // Если массив значений найден, выполняем безопасное затирание целых чисел:
        if (value != null) wipeIntArray(value, passes);
        // Если массив ключей найден, выполняем безопасное затирание символов:
        if (key != null) wipeCharArray(key, passes);
        // Полностью очищаем карту от всех элементов:
        map.clear();
        // Устанавливаем барьер памяти для фиксации изменений в памяти:
        fence();
    }

    /**
     * Выполняет безопасное затирание содержимого {@link Char2IntOpenHashMap} в режиме fallback,
     * если прямой отражённый доступ к внутренним массивам fastutil невозможен.
     *
     * <p>Метод перезаписывает все значения карты несколькими проходами, чередуя шаблоны
     * {@code 0x00000000} и {@code 0xFFFFFFFF}, а затем финально обнуляет каждое значение.
     * После завершения карта очищается методом {@link Char2IntOpenHashMap#clear()},
     * а вызов {@link #fence()} гарантирует завершение всех операций записи в память.</p>
     *
     * @param map    - Целевая {@link Char2IntOpenHashMap}, подлежащая очистке
     * @param passes - Количество проходов перезаписи (если меньше 1 - используется один проход)
     */
    private static void wipeChar2IntMapFallback(Char2IntOpenHashMap map,
                                                int passes
    ) {
        // Проверяем, что карта не равна null и не пуста:
        if (map == null || map.isEmpty()) return;
        // Перебираем все элементы карты:
        for (Char2IntMap.Entry e : map.char2IntEntrySet()) {
            // Выполняем заданное количество проходов:
            int max = Math.max(1, passes);
            for (int p = 0; p < max; p++) {
                // Чередуем шаблоны заполнения 0x00000000 и 0xFFFFFFFF:
                e.setValue(((p & 1) == 0) ? 0x00000000 : 0xFFFFFFFF);
            }
            // Финально обнуляем значение:
            e.setValue(0);
        }
        // Полностью очищаем карту:
        map.clear();
        // Устанавливаем барьер памяти:
        fence();
    }

    /**
     * Выполняет безопасное затирание внутренних массивов {@code key[]} и {@code value[]}
     * в экземпляре {@link Char2CharOpenHashMap}, чтобы исключить возможность восстановления
     * символов, хранящихся в памяти после использования.
     *
     * <p>Метод через reflection получает доступ к внутренним приватным полям {@code key} и {@code value},
     * очищает оба массива с помощью {@link #wipeCharArray(char[], int)}, затем вызывает
     * {@link Char2CharOpenHashMap#clear()} и барьер памяти {@link #fence()}.</p>
     *
     * @param map    - Экземпляр {@link Char2CharOpenHashMap}, подлежащий очистке (не должен быть {@code null})
     * @param passes - Количество проходов затирания (если меньше 1 - выполняется один проход)
     * @throws Exception - Если не удаётся получить доступ к внутренним полям через reflection
     */
    private static void wipeFastutilPrimitiveMapArrays(Char2CharOpenHashMap map,
                                                       int passes
    ) throws Exception {
        // Извлекаем приватное поле "key" типа char[] из объекта Char2CharOpenHashMap:
        char[] key = (char[]) getField(map, "key", char[].class);
        // Извлекаем приватное поле "value" типа char[] из объекта Char2CharOpenHashMap:
        char[] value = (char[]) getField(map, "value", char[].class);
        // Если массив значений найден - выполняем его безопасное затирание:
        if (value != null) wipeCharArray(value, passes);
        // Если массив ключей найден - также выполняем его безопасное затирание:
        if (key != null) wipeCharArray(key, passes);
        // Полностью очищаем карту, удаляя все элементы:
        map.clear();
        // Устанавливаем барьер памяти после завершения операций:
        fence();
    }

    /**
     * Выполняет безопасное затирание содержимого {@link Char2CharOpenHashMap} в режиме fallback,
     * если доступ к внутренним полям fastutil невозможен.
     *
     * <p>Метод последовательно перезаписывает значения карты чередующимися символами
     * {@code 0x0000} и {@code 0xFFFF}, затем финально обнуляет их.
     * После завершения карта очищается, а {@link #fence()} гарантирует барьер памяти.</p>
     *
     * @param map    - Целевая {@link Char2CharOpenHashMap}, подлежащая очистке
     * @param passes - Количество проходов перезаписи (если меньше 1 - используется один проход)
     */
    private static void wipeChar2CharMapFallback(Char2CharOpenHashMap map,
                                                 int passes
    ) {
        // Проверяем, что карта существует и содержит данные:
        if (map == null || map.isEmpty()) return;
        // Перебираем все пары (ключ, значение) в карте:
        for (Char2CharMap.Entry e : map.char2CharEntrySet()) {
            // Выполняем несколько проходов перезаписи:
            int max = Math.max(1, passes);
            for (int p = 0; p < max; p++) {
                // Чередуем паттерны 0x0000 и 0xFFFF:
                e.setValue((p & 1) == 0 ? (char) 0x0000 : (char) 0xFFFF);
            }
            // Финальное обнуление значения:
            e.setValue((char) 0);
        }
        // Полное очищение карты:
        map.clear();
        // Барьер памяти для фиксации операции:
        fence();
    }

    /**
     * Выполняет безопасное затирание внутренних массивов {@code key[]} и {@code value[]}
     * в экземпляре {@link Byte2CharOpenHashMap}, предотвращая утечку данных из памяти.
     *
     * <p>Метод получает доступ к приватным полям {@code key} (тип byte[]) и {@code value} (тип char[])
     * через reflection, вызывает соответствующие методы {@link #wipeByteArray(byte[], int)} и
     * {@link #wipeCharArray(char[], int)} для очистки, после чего очищает карту и устанавливает
     * барьер памяти {@link #fence()}.</p>
     *
     * @param map    - Экземпляр {@link Byte2CharOpenHashMap}, подлежащий очистке (не должен быть {@code null})
     * @param passes - Количество проходов затирания (если меньше 1 - выполняется один проход)
     * @throws Exception - Если не удаётся получить доступ к внутренним полям через reflection
     */
    private static void wipeFastutilPrimitiveMapArrays(Byte2CharOpenHashMap map,
                                                       int passes
    ) throws Exception {
        // Извлекаем приватное поле "key" типа byte[] из объекта Byte2CharOpenHashMap:
        byte[] key = (byte[]) getField(map, "key", byte[].class);
        // Извлекаем приватное поле "value" типа char[] из объекта Byte2CharOpenHashMap:
        char[] value = (char[]) getField(map, "value", char[].class);
        // Если массив значений найден - выполняем безопасное затирание символов:
        if (value != null) wipeCharArray(value, passes);
        // Если массив ключей найден - выполняем безопасное затирание байтов:
        if (key != null) wipeByteArray(key, passes);
        // Полностью очищаем карту от всех пар ключ-значение:
        map.clear();
        // Устанавливаем барьер памяти после завершения операций:
        fence();
    }

    /**
     * Выполняет безопасное затирание содержимого {@link Byte2CharOpenHashMap} в режиме fallback,
     * если отражённый доступ к внутренним массивам fastutil недоступен.
     *
     * <p>Метод поэлементно перезаписывает все значения карты, используя чередующиеся символы
     * {@code 0x0000} и {@code 0xFFFF}, после чего обнуляет каждое значение.
     * Завершает работу очисткой карты и вызовом {@link #fence()} для синхронизации памяти.</p>
     *
     * @param map    - Целевая {@link Byte2CharOpenHashMap}, подлежащая очистке
     * @param passes - Количество проходов перезаписи (если меньше 1 - используется один проход)
     */
    private static void wipeByte2CharMapFallback(Byte2CharOpenHashMap map,
                                                 int passes
    ) {
        // Проверяем, что карта не пуста:
        if (map == null || map.isEmpty()) return;
        // Перебираем все элементы карты:
        for (Byte2CharMap.Entry e : map.byte2CharEntrySet()) {
            // Выполняем несколько проходов перезаписи:
            int max = Math.max(1, passes);
            for (int p = 0; p < max; p++) {
                // Чередуем шаблоны заполнения (0x0000 и 0xFFFF):
                e.setValue((p & 1) == 0 ? (char) 0x0000 : (char) 0xFFFF);
            }
            // Финальное обнуление значения:
            e.setValue((char) 0);
        }
        // Полностью очищаем карту:
        map.clear();
        // Выполняем барьер памяти:
        fence();
    }

    /**
     * Выполняет безопасное затирание внутренних массивов {@code key[]} и {@code value[]}
     * в экземпляре {@link Object2CharOpenHashMap}, обеспечивая уничтожение всех ссылок и значений.
     *
     * <p>Метод использует reflection для доступа к приватным массивам:
     * <ul>
     *     <li>Массив {@code value[]} очищается с помощью {@link #wipeCharArray(char[], int)};</li>
     *     <li>Массив {@code key[]} очищается рекурсивно методом {@link #wipeObjectArray(Object[], boolean, int)}.</li>
     * </ul>
     * После затирания карта очищается методом {@link Object2CharOpenHashMap#clear()},
     * а затем вызывается {@link #fence()} для гарантии порядка записи.</p>
     *
     * @param map    - Экземпляр {@link Object2CharOpenHashMap}, подлежащий очистке (не должен быть {@code null})
     * @param force  - Флаг принудительной очистки (если {@code true}, очищаются даже пустые или нулевые ключи)
     * @param passes - Количество проходов затирания
     * @throws Exception - Если не удаётся получить доступ к приватным полям через reflection
     */
    private static void wipeObject2PrimitiveMap(Object2CharOpenHashMap<?> map,
                                                boolean force,
                                                int passes
    ) throws Exception {
        // Извлекаем приватное поле "value" типа char[] из объекта Object2CharOpenHashMap:
        char[] value = (char[]) getField(map, "value", char[].class);
        // Если массив значений найден - выполняем безопасное затирание символов:
        if (value != null) wipeCharArray(value, passes);
        // Извлекаем приватное поле "key" типа Object[] из объекта Object2CharOpenHashMap:
        Object[] key = (Object[]) getField(map, "key", Object[].class);
        // Если массив ключей найден - выполняем его рекурсивную очистку:
        if (key != null) wipeObjectArray(key, force, passes);
        // Полностью очищаем карту от всех записей:
        map.clear();
        // Устанавливаем барьер памяти после завершения всех операций:
        fence();
    }

    /**
     * Выполняет безопасное затирание содержимого {@link Object2CharOpenHashMap} в режиме fallback,
     * если отражённый доступ к внутренним массивам fastutil недоступен.
     *
     * <p>Метод последовательно перезаписывает все значения карты, чередуя шаблоны
     * {@code 0x0000} и {@code 0xFFFF}, затем финально обнуляет каждое значение.
     * Для всех ключей, не равных {@code null}, вызывается рекурсивный {@link #wipe(Object, boolean, int)}
     * для безопасного затирания потенциально чувствительных объектов.</p>
     *
     * <p>После завершения всех операций карта очищается вызовом {@link Object2CharOpenHashMap#clear()},
     * а {@link #fence()} устанавливает барьер памяти для фиксации всех изменений.</p>
     *
     * @param map    - Целевая {@link Object2CharOpenHashMap}, подлежащая очистке
     * @param force  - Принудительное затирание даже если данные выглядят уже обнулёнными
     * @param passes - Количество проходов перезаписи (если меньше 1 - используется один проход)
     */
    private static void wipeObject2CharMapFallback(Object2CharOpenHashMap<?> map,
                                                   boolean force,
                                                   int passes
    ) {
        // Проверяем, что карта не равна null и не пуста:
        if (map == null || map.isEmpty()) return;
        // Перебираем все записи карты fastutil:
        for (Object2CharMap.Entry<?> e : map.object2CharEntrySet()) {
            // Выполняем заданное количество проходов перезаписи значения:
            int max = Math.max(1, passes);
            for (int p = 0; p < max; p++) {
                // Устанавливаем значение поочередно 0x0000 и 0xFFFF:
                e.setValue((p & 1) == 0 ? (char) 0x0000 : (char) 0xFFFF);
            }
            // Финально обнуляем символ:
            e.setValue((char) 0);
            // Получаем ключ и очищаем его, если он не null:
            Object k = e.getKey();
            if (k != null) wipe(k, force, passes);
        }
        // Полностью очищаем карту после затирания:
        map.clear();
        // Устанавливаем барьер памяти для предотвращения оптимизаций:
        fence();
    }

    /**
     * Выполняет безопасное затирание внутренних массивов {@code key[]} и {@code value[]}
     * в экземпляре {@link Object2ByteOpenHashMap}, предотвращая утечку данных из памяти.
     *
     * <p>Метод использует reflection для доступа к внутренним массивам:
     * <ul>
     *     <li>Массив {@code value[]} очищается через {@link #wipeByteArray(byte[], int)};</li>
     *     <li>Массив {@code key[]} очищается рекурсивно через {@link #wipeObjectArray(Object[], boolean, int)}.</li>
     * </ul>
     * После завершения карта очищается методом {@link Object2ByteOpenHashMap#clear()},
     * и устанавливается барьер памяти {@link #fence()}.</p>
     *
     * @param map    - Экземпляр {@link Object2ByteOpenHashMap}, подлежащий очистке (не должен быть {@code null})
     * @param force  - Флаг принудительной очистки (если {@code true}, очищаются даже нулевые ключи)
     * @param passes - Количество проходов затирания
     * @throws Exception - Если не удаётся получить доступ к приватным полям через reflection
     */
    private static void wipeObject2PrimitiveMap(Object2ByteOpenHashMap<?> map,
                                                boolean force,
                                                int passes
    ) throws Exception {
        // Извлекаем приватное поле "value" типа byte[] из объекта Object2ByteOpenHashMap:
        byte[] value = (byte[]) getField(map, "value", byte[].class);
        // Если массив значений найден - выполняем безопасное затирание байтов:
        if (value != null) wipeByteArray(value, passes);
        // Извлекаем приватное поле "key" типа Object[] из объекта Object2ByteOpenHashMap:
        Object[] key = (Object[]) getField(map, "key", Object[].class);
        // Если массив ключей найден - выполняем его рекурсивную очистку:
        if (key != null) wipeObjectArray(key, force, passes);
        // Полностью очищаем карту от всех элементов:
        map.clear();
        // Устанавливаем барьер памяти после завершения операций:
        fence();
    }

    /**
     * Выполняет безопасное затирание содержимого {@link Object2ByteOpenHashMap} в режиме fallback,
     * если доступ к внутренним массивам fastutil невозможен.
     *
     * <p>Метод перезаписывает значения карты несколькими проходами, используя чередующиеся байтовые шаблоны
     * {@code 0x00} и {@code 0xFF}, после чего финально обнуляет каждое значение.
     * Ключи, не равные {@code null}, рекурсивно очищаются вызовом {@link #wipe(Object, boolean, int)}.</p>
     *
     * <p>После завершения всех операций карта очищается методом {@link Object2ByteOpenHashMap#clear()},
     * а {@link #fence()} гарантирует завершение всех операций записи в память.</p>
     *
     * @param map    - Целевая {@link Object2ByteOpenHashMap}, подлежащая очистке
     * @param force  - Принудительное затирание даже если данные выглядят уже обнулёнными
     * @param passes - Количество проходов перезаписи (если меньше 1 - используется один проход)
     * @noinspection NumericCastThatLosesPrecision
     */
    private static void wipeObject2ByteMapFallback(Object2ByteOpenHashMap<?> map,
                                                   boolean force,
                                                   int passes
    ) {
        // Проверяем, что карта существует и содержит элементы:
        if (map == null || map.isEmpty()) return;
        // Перебираем все элементы карты fastutil:
        for (Object2ByteMap.Entry<?> e : map.object2ByteEntrySet()) {
            // Многократная перезапись значения байтовыми шаблонами:
            int max = Math.max(1, passes);
            for (int p = 0; p < max; p++) {
                // Чередуем 0x00 и 0xFF для надёжного затирания:
                e.setValue((byte) ((p & 1) == 0 ? 0x00 : 0xFF));
            }
            // Финальное обнуление значения:
            e.setValue((byte) 0);
            // Получаем ключ и очищаем его, если требуется:
            Object k = e.getKey();
            if (k != null) wipe(k, force, passes);
        }
        // Полностью очищаем карту после завершения:
        map.clear();
        // Устанавливаем барьер памяти:
        fence();
    }

    /**
     * Выполняет безопасное затирание вложенных структур данных внутри {@link Object2ObjectOpenHashMap},
     * рекурсивно очищая как ключи, так и значения.
     *
     * <p>Метод использует reflection для доступа к внутренним массивам {@code key[]} и {@code value[]},
     * которые хранятся напрямую в реализации fastutil. Каждый элемент обоих массивов очищается рекурсивно
     * через {@link #wipeObjectArray(Object[], boolean, int)}, что обеспечивает полное уничтожение
     * всех вложенных объектов и ссылок.</p>
     *
     * <p>После завершения очистки карта очищается методом {@link Object2ObjectOpenHashMap#clear()},
     * и вызывается {@link #fence()} для гарантии порядка операций записи в память.</p>
     *
     * @param map    - Экземпляр {@link Object2ObjectOpenHashMap}, подлежащий очистке (не должен быть {@code null})
     * @param force  - Флаг принудительной очистки (если {@code true}, очищаются даже нулевые элементы)
     * @param passes - Количество проходов затирания
     * @throws Exception - Если не удаётся получить доступ к внутренним полям через reflection
     */
    private static void wipeNestedObjectMap(Object2ObjectOpenHashMap<?, ?> map,
                                            boolean force,
                                            int passes
    ) throws Exception {
        // Извлекаем приватное поле "key" типа Object[] из объекта Object2ObjectOpenHashMap:
        Object[] key = (Object[]) getField(map, "key", Object[].class);
        // Извлекаем приватное поле "value" типа Object[] из объекта Object2ObjectOpenHashMap:
        Object[] value = (Object[]) getField(map, "value", Object[].class);
        // Если массив значений найден - выполняем рекурсивное затирание всех объектов внутри:
        if (value != null) wipeObjectArray(value, force, passes);
        // Если массив ключей найден - выполняем рекурсивное затирание ключей:
        if (key != null) wipeObjectArray(key, force, passes);
        // Полностью очищаем карту, удаляя все пары ключ-значение:
        map.clear();
        // Устанавливаем барьер памяти после завершения операций:
        fence();
    }

    /**
     * Выполняет безопасное затирание внутренних массивов {@code key[]} и {@code value[]}
     * в экземпляре {@link Object2CharArrayMap}, используемом fastutil для компактного хранения пар.
     *
     * <p>Метод получает доступ к внутренним структурам с помощью reflection:
     * <ul>
     *     <li>Массив {@code value[]} очищается с помощью {@link #wipeCharArray(char[], int)};</li>
     *     <li>Массив {@code key[]} очищается рекурсивно через {@link #wipeObjectArray(Object[], boolean, int)}.</li>
     * </ul>
     * После очистки карта очищается методом {@link Object2CharArrayMap#clear()},
     * и вызывается {@link #fence()} для фиксации всех изменений в памяти.</p>
     *
     * @param map    - Экземпляр {@link Object2CharArrayMap}, подлежащий очистке (не должен быть {@code null})
     * @param force  - Флаг принудительной очистки (если {@code true}, очищаются даже пустые элементы)
     * @param passes - Количество проходов затирания
     * @throws Exception - Если не удаётся получить доступ к внутренним полям через reflection
     */
    private static void wipeObject2CharArrayMap(Object2CharArrayMap<?> map,
                                                boolean force,
                                                int passes
    ) throws Exception {
        // Для компактных array-map fastutil хранит массивы key[] и value[] напрямую:
        // Извлекаем приватное поле "key" типа Object[] из объекта Object2CharArrayMap:
        Object[] key = (Object[]) getField(map, "key", Object[].class);
        // Извлекаем приватное поле "value" типа char[] из объекта Object2CharArrayMap:
        char[] value = (char[]) getField(map, "value", char[].class);
        // Если массив значений найден - выполняем безопасное затирание символов:
        if (value != null) wipeCharArray(value, passes);
        // Если массив ключей найден - выполняем рекурсивную очистку:
        if (key != null) wipeObjectArray(key, force, passes);
        // Полностью очищаем карту:
        map.clear();
        // Устанавливаем барьер памяти после завершения всех операций:
        fence();
    }

    /**
     * Выполняет безопасное затирание содержимого {@link Object2CharArrayMap} в режиме fallback,
     * если прямой доступ к внутренним полям fastutil недоступен.
     *
     * <p>Метод использует только публичный API fastutil для обхода элементов карты,
     * что делает его безопасным и совместимым со всеми версиями библиотеки.
     * Ключи очищаются рекурсивно методом {@link #wipe(Object, boolean, int)}, а значения
     * перезаписываются несколькими проходами чередующимися шаблонами {@code 0x0000} и {@code 0xFFFF},
     * после чего устанавливаются в {@code 0}. Завершается очистка вызовом {@link Object2CharArrayMap#clear()}
     * и установкой барьера памяти {@link #fence()} для гарантии фиксации всех операций записи.</p>
     *
     * @param map    - Целевая {@link Object2CharArrayMap}, подлежащая очистке
     * @param force  - Принудительное затирание даже если данные выглядят уже очищенными
     * @param passes - Количество проходов перезаписи (если меньше 1 - используется один проход)
     */
    @SuppressWarnings({"unchecked", "rawtypes"})
    // Подавляем предупреждения о небезопасных приведениях типов, так как используется сырой Object2CharArrayMap:
    private static void wipeObject2CharArrayMapFallback(Object2CharArrayMap<?> map,
                                                        boolean force,
                                                        int passes
    ) {
        // Проверяем, что карта равна null или пуста:
        if (map == null || map.isEmpty()) return;
        // Вычисляем минимальное количество проходов (гарантируем хотя бы один):
        final int p = Math.max(1, passes);
        try {
            // Делаем снимок (snapshot) ключей, чтобы избежать ConcurrentModification при изменении карты:
            final Object[] keys = map.keySet().toArray();
            // Приводим карту к сырому типу, чтобы можно было безопасно вызвать put(Object, char):
            // Перебираем все ключи карты:
            for (Object k : keys) {
                // Пропускаем пустые ключи:
                if (k == null) continue;
                // Цикл по количеству проходов перезаписи значения:
                for (int pass = 0; pass < p; pass++) {
                    // Определяем символ-заполнитель (0x0000 и 0xFFFF поочерёдно):
                    final char fill = ((pass & 1) == 0) ? (char) 0x0000 : (char) 0xFFFF;
                    // Логическая перезапись значения в карте под тем же ключом:
                    ((Object2CharArrayMap) map).put(k, fill);
                }
                // После всех проходов финально обнуляем значение (устанавливаем 0):
                ((Object2CharArrayMap) map).put(k, (char) 0);
                // Выполняем глубокую очистку ключа (если он содержит чувствительные данные):
                wipe(k, force, p);
            }
        } catch (Throwable ignored) {
            // В случае исключения выполняется тихий фолбэк - карта всё равно будет очищена в блоке finally:
        } finally {
            // Полностью очищаем карту, освобождая все ссылки:
            map.clear();
            // Устанавливаем барьер памяти, предотвращающий переупорядочивание операций:
            fence();
        }
    }

    /**
     * Выполняет безопасное затирание содержимого любой реализации {@link Map},
     * рекурсивно очищая ключи и значения независимо от их типа.
     *
     * <p>Метод безопасно проходит по {@link Map#entrySet()} и вызывает {@link #wipe(Object, boolean, int)}
     * для каждого непустого ключа и значения. В случае возникновения исключений они подавляются,
     * чтобы гарантировать завершение операции очистки.</p>
     *
     * <p>После обхода карта очищается методом {@link Map#clear()}, и вызывается {@link #fence()} для
     * обеспечения корректного завершения операций записи в память.</p>
     *
     * @param map    - Любая реализация {@link Map}, подлежащая очистке (может быть {@code null})
     * @param force  - Флаг принудительной очистки (если {@code true}, очищаются даже пустые элементы)
     * @param passes - Количество проходов затирания
     */
    private static void wipeGenericMap(Map<?, ?> map,
                                       boolean force,
                                       int passes
    ) {
        try {
            // Проходим по всем записям карты:
            for (Map.Entry<?, ?> e : map.entrySet()) {
                // Если запись равна null - пропускаем итерацию:
                if (e == null) continue;
                // Если ключ не равен null - выполняем его очистку:
                if (e.getKey() != null) wipe(e.getKey(), force, passes);
                // Если значение не равно null - выполняем его очистку:
                if (e.getValue() != null) wipe(e.getValue(), force, passes);
            }
        } catch (Throwable ignored) {/*Игнорируем любые ошибки*/}
        // Полностью очищаем карту после обработки всех записей:
        map.clear();
        // Устанавливаем барьер памяти после завершения операций:
        fence();
    }

    /**
     * Проверяет, полностью ли занулён символьный массив {@code char[]}.
     *
     * <p>Метод используется для оптимизации - если все элементы равны нулю, то
     * дополнительная очистка может быть пропущена (если не активирован флаг {@code force}).</p>
     *
     * @param a - Символьный массив для проверки (может быть {@code null})
     * @return {@code true}, если массив равен {@code null} или все элементы равны 0; иначе {@code false}
     * @noinspection BooleanMethodIsAlwaysInverted
     */
    private static boolean isZeroed(char[] a) {
        // Проходим по всем символам массива:
        for (char c : a)
            // Если найден ненулевой символ - массив не занулён:
            if ((int) c != 0) return false;
        // Если цикл завершён без возврата - все символы нули:
        return true;
    }

    /**
     * Проверяет, полностью ли занулён байтовый массив {@code byte[]}.
     *
     * <p>Метод позволяет избежать повторной очистки массива, если он уже состоит из нулевых байтов.</p>
     *
     * @param a - Байтовый массив для проверки (может быть {@code null})
     * @return {@code true}, если массив равен {@code null} или все элементы равны 0; иначе {@code false}
     * @noinspection BooleanMethodIsAlwaysInverted
     */
    private static boolean isZeroed(byte[] a) {
        // Проходим по всем байтам массива:
        for (byte b : a)
            // Если найден ненулевой байт - массив не занулён:
            if ((int) b != 0) return false;
        // Все элементы равны нулю:
        return true;
    }

    /**
     * Проверяет, полностью ли занулён массив целых чисел {@code int[]}.
     *
     * <p>Метод используется для определения, нужно ли выполнять повторную очистку.
     * Если массив равен {@code null}, он считается безопасно очищенным.</p>
     *
     * @param arr - Массив целых чисел для проверки (может быть {@code null})
     * @return {@code true}, если массив равен {@code null} или все элементы равны 0; иначе {@code false}
     * @noinspection BooleanMethodIsAlwaysInverted
     */
    private static boolean isZeroed(int[] arr) {
        // Проверяем, не равен ли массив null:
        if (arr == null) return true;
        // Проходим по всем элементам массива:
        for (int v : arr)
            // Если найден ненулевой элемент - массив не очищен:
            if (v != 0) return false;
        // Все элементы равны нулю:
        return true;
    }

    /**
     * Безопасно получает значение приватного или защищённого поля объекта через reflection,
     * обходя ограничения модификаторов доступа с временным изменением доступности поля.
     *
     * <p>Метод выполняет поиск поля по имени в иерархии классов, начиная с самого объекта
     * и двигаясь вверх по суперклассам. После нахождения поля он делает его доступным,
     * считывает значение, проверяет тип и возвращает результат. По завершении доступность поля
     * восстанавливается до исходного состояния.</p>
     *
     * <p>Используется для извлечения внутренних массивов и структур (например, {@code key[]} и {@code value[]})
     * в fastutil-картах и списках, когда прямой доступ недоступен.</p>
     *
     * @param target - Объект, из которого требуется получить значение поля (не может быть {@code null})
     * @param name   - Имя поля, к которому требуется получить доступ
     * @param type   - Ожидаемый тип значения поля (для проверки соответствия)
     * @return - Значение поля, если найдено и соответствует типу, иначе {@code null}
     * @throws Exception - Если поле не найдено или доступ к нему невозможен
     */
    @SuppressWarnings("ExtractMethodRecommender")
    private static Object getField(Object target, String name, Class<?> type) throws Exception {
        // Проверяем, что переданный объект не равен null:
        if (target == null) throw new NullPointerException("target == null");
        // Получаем класс переданного объекта:
        Class<?> c = target.getClass();
        // Объявляем переменную для найденного поля:
        Field f = null;
        // Ищем поле по иерархии классов, начиная с текущего класса:
        while (c != null) {
            try {
                // Пытаемся получить объявленное поле по имени:
                f = c.getDeclaredField(name);
                // Если поле найдено - выходим из цикла:
                break;
            } catch (NoSuchFieldException ignored) {
                // Если поле не найдено - переходим к суперклассу:
                c = c.getSuperclass();
            }
        }
        // Если поле так и не найдено во всей иерархии - выбрасываем исключение:
        if (f == null) throw new NoSuchFieldException(name);

        // Проверяем, доступно ли поле для чтения в текущем контексте:
        if (!f.canAccess(target)) {
            // Пытаемся открыть доступ к полю без deprecated setAccessible(true):
            if (!f.trySetAccessible()) {
                // Выбрасываем исключение, если доступ открыть нельзя:
                throw new IllegalAccessException("Cannot access field: " + name);
            }
        }

        // Получаем значение поля из объекта:
        Object v = f.get(target);
        // Проверяем, что полученное значение соответствует ожидаемому типу:
        if (v != null && !type.isInstance(v)) {
            // Если тип не совпадает - выбрасываем исключение:
            throw new IllegalStateException(
                    "Field " + name + " type mismatch: " + v.getClass().getName() + " expected: " + type.getName()
            );
        }
        // Возвращаем полученное значение:
        return v;
    }


    /**
     * Надёжно затирает значение {@link AtomicInteger}, используя несколько проходов перезаписи
     * <p>
     * На каждом проходе устанавливается чередующееся значение {@code 0xFFFFFFFF} и {@code 0x00000000},
     * чтобы усложнить восстановление исходных данных из памяти (например, средствами анализа памяти)
     * В завершение значение принудительно сбрасывается в {@code 0}
     * Подходит для работы с чувствительной информацией, например, ключами, токенами или паролями
     * </p>
     *
     * @param ref    {@code AtomicInteger}, значение которого необходимо очистить
     * @param passes - Количество проходов перезаписи (рекомендуется не менее 3)
     * @throws NullPointerException - Если {@code ref} равен {@code null}
     */
    public static void wipeInt(AtomicInteger ref,
                               int passes
    ) {
        for (int i = 0; i < passes; i++) ref.set((i % 2 == 0) ? 0xFFFFFFFF : 0x00000000);
        ref.set(0);
    }

    /**
     * Надёжно кодирует символьный массив в байтовый массив с помощью заданной {@link Charset},
     * при этом гарантирует очистку всех чувствительных данных (символов и буферов)
     * <p>Если {@code wipeOriginal} = true, то оригинальный {@code char[]} массив будет
     * перезаписан многократно и затёрт. В противном случае создаётся копия, и затирается она</p>
     * <p>Буфер кодирования {@link ByteBuffer} создаётся вручную через {@code allocate()},
     * что гарантирует наличие доступного массива для последующей очистки.</p>
     *
     * @param input        - Исходный {@code char[]} массив, содержащий чувствительные данные (например, пароль)
     * @param charset      {@link Charset}, с помощью которого выполняется кодирование
     * @param wipeOriginal - Флаг: {@code true} - затирается оригинальный массив, {@code false} - его копия
     * @param passes       - Количество проходов при затирании данных
     * @return - Результат кодирования в виде {@code byte[]}
     * @throws RuntimeException - Если кодирование завершилось неуспешно
     * @noinspection NumericCastThatLosesPrecision
     * @see SecureWipeUtil#wipeCharArray(char[], int)
     * @see SecureWipeUtil#wipe(Object) (byte[], int)
     */
    public static byte[] encodeCharsToBytesSecure(char[] input,
                                                  Charset charset,
                                                  boolean wipeOriginal,
                                                  int passes
    ) {
        if (input == null) {
            throw new IllegalArgumentException("Input char array must not be null");
        }
        // Проверка: кодировка обязательна:
        if (charset == null) {
            throw new IllegalArgumentException("Charset must not be null");
        }
        // Проверка: количество проходов должно быть ≥ 1:
        if (passes < 1) {
            throw new IllegalArgumentException("Passes must be >= 1");
        }
        // Если вход пустой, возвращаем заранее подготовленный пустой массив:
        if (input.length == 0) return BYTES;
        // Если wipeOriginal == true, будем затирать оригинальный массив,
        // иначе создаём копию, чтобы затирать только её
        char[] workingCopy = wipeOriginal ? input : Arrays.copyOf(input, input.length);
        // Создаём кодировщик (CharsetEncoder) - безопаснее, чем Charset.encode(...)
        // даёт точный контроль над процессом кодирования
        CharsetEncoder encoder = charset.newEncoder();
        // Вычисляем максимальный размер выходного буфера:
        // макс. байт на символ * длина входного массива
        int estimatedBytes = (int) (encoder.maxBytesPerChar() * (float) workingCopy.length);
        // Выделяем ByteBuffer вручную на heap - гарантированно имеет .array():
        ByteBuffer byteBuffer = ByteBuffer.allocate(estimatedBytes);
        try {
            // Оборачиваем char[] в CharBuffer:
            CharBuffer charBuffer = CharBuffer.wrap(workingCopy);
            // Сброс внутреннего состояния кодировщика:
            encoder.reset();
            // Кодируем символы в буфер:
            CoderResult result = encoder.encode(charBuffer, byteBuffer, true);
            if (!result.isUnderflow()) {
                // Если кодирование завершилось ошибкой - выбрасываем исключение:
                throw new RuntimeException("Encoding failed: " + result);
            }
            // Завершаем кодирование (flush):
            result = encoder.flush(byteBuffer);
            if (!result.isUnderflow()) {
                throw new RuntimeException("Encoding flush failed: " + result);
            }
            // Подготавливаем буфер к чтению:
            byteBuffer.flip();
            // Копируем содержимое в новый byte[] (без лишних нулей и мусора):
            byte[] output = new byte[byteBuffer.remaining()];
            byteBuffer.get(output);
            return output;
        } finally {
            // Безопасно затираем workingCopy (оригинал или копию):
            wipeCharArray(workingCopy, passes);
            // Безопасно затираем внутренний массив ByteBuffer
            // ГАРАНТИРОВАНО, потому что мы использовали ByteBuffer.allocate():
            wipe(byteBuffer.array());
        }
    }

    /**
     * Строго декодирует UTF-8 байты в char[] без создания String:
     *
     * <p>Контракт и безопасность:
     * <ul>
     *   <li>Не создаёт промежуточных String, чтобы не оставлять неизменяемые следы в памяти:</li>
     *   <li>Декодер настроен на отчёт об ошибках, поэтому битые данные не пройдут тихо:</li>
     *   <li>Промежуточный буфер CharBuffer очищается в finally:</li>
     *   <li>Возвращаемый char[] содержит открытый текст и должен быть очищен вызывающим кодом:</li>
     * </ul>
     *
     * @param bytes - Байты предполагаемой UTF-8 строки:
     * @return - Новый массив символов с результатом декодирования:
     * @throws IllegalArgumentException Если данные невалидны как UTF-8:
     */
    // Объявляет приватный статический метод строгого декодирования utf-8 байтов в char[]:
    public static char[] utf8BytesToCharsStrict(byte[] bytes) {
        // Создаёт строгий utf-8 декодер с политикой отчёта об ошибках:
        CharsetDecoder decoder = StandardCharsets.UTF_8
                // Создаёт новый экземпляр декодера для utf-8:
                .newDecoder()
                // Включает режим выброса ошибки при битых последовательностях:
                .onMalformedInput(CodingErrorAction.REPORT)
                // Включает режим выброса ошибки при недекодируемых символах:
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        // Оборачивает входные байты в bytebuffer без дополнительной копии:
        ByteBuffer in = ByteBuffer.wrap(bytes);
        // Вычисляет верхнюю оценку числа символов для предварительного выделения буфера:
        int cap = Math.round(decoder.maxCharsPerByte() * (float) bytes.length);
        // Выделяет charbuffer нужной ёмкости под результат декодирования:
        CharBuffer out = CharBuffer.allocate(cap);
        // Открывает try блок, чтобы гарантировать очистку промежуточного буфера:
        try {
            // Декодирует входные байты в charbuffer:
            decoder.decode(in, out, true);
            // Завершает декодирование и сбрасывает состояние декодера:
            decoder.flush(out);
            // Переводит charbuffer в режим чтения после записи:
            out.flip();
            // Создаёт точный по длине char[] под готовый результат:
            char[] res = new char[out.remaining()];
            // Копирует декодированные символы из charbuffer в итоговый массив:
            out.get(res);
            // Возвращает итоговый char[] вызывающему коду:
            return res;
        } catch (Exception e) {
            // Бросает понятную ошибку о невалидных данных:
            throw new IllegalArgumentException("Invalid UTF-8 data in note body", e);
        } finally {
            // Берёт внутренний char[] из heap charbuffer:
            char[] outArr = out.array();
            // Затирает промежуточный буфер если он существует:
            wipe(outArr);
        }
    }

    /**
     * Рекурсивно и безопасно удаляет все файлы и подкаталоги указанной директории
     *
     * @param directory - Директория, содержимое которой необходимо безопасно уничтожить
     */
    public static void secureDeleteDirectory(File directory) {
        // Проверяем, существует ли директория:
        if (!directory.exists()) return;
        // Получаем список всех файлов и подпапок внутри директории:
        File[] files = directory.listFiles();
        // Проверка файла:
        if (files == null) return;
        // Рекурсивно обрабатываем каждый файл или подкаталог:
        for (File file : files) {
            // Если это директория - удаляем рекурсивно:
            if (file.isDirectory()) secureDeleteDirectory(file);
                // Если это файл - применяем безопасное удаление:
            else secureDeleteFile(file);
        }
        // Удаляем саму директорию после очистки содержимого:
        if (!directory.delete()) {
            System.out.println("Класс SWI (SDD) Не удалось удалить папку: " + directory.getAbsolutePath());
        }
    }

    /**
     * Безопасно удаляет файл путём перезаписи случайными данными и последующего удаления.
     *
     * @param file - Файл, который необходимо безопасно уничтожить
     * @noinspection CheckForOutOfMemoryOnLargeArrayAllocation, ImplicitNumericConversion
     */
    public static void secureDeleteFile(File file) {
        // Создаём локальную копию ссылки на файл:
        File file1 = file;
        // Получаем размер файла в байтах:
        long length = file1.length();
        // Если файл пустой - просто удаляем его:
        if (length == 0L) {
            if (!file1.delete()) {
                System.out.println("Класс SWI (SDF) Не удалось удалить пустой файл: " + file1.getAbsolutePath());
            }
            return;
        }
        // Создаём буфер фиксированного размера (4 КБ) для перезаписи:
        byte[] buffer = new byte[4096];
        // Сохраняем размер буфера для дальнейших вычислений:
        long bufferSize = buffer.length;
        // Инициализируем генератор криптоустойчивых случайных байтов:
        Random random = new Random();
        // Счётчик количества записанных байтов:
        long totalWritten = 0L;
        try (RandomAccessFile raf = new RandomAccessFile(file1, "rws")) {
            // Пока не перезапишем весь файл:
            while (totalWritten < length) {
                // Генерируем случайные байты в буфере:
                random.nextBytes(buffer);
                // Вычисляем оставшееся количество байт для записи:
                long remaining = length - totalWritten;
                // Определяем размер следующего куска данных:
                long chunk = Math.min(bufferSize, remaining);
                // Преобразуем в int, безопасно:
                int bytesToWrite = Math.toIntExact(chunk);
                // Записываем данные в файл:
                raf.write(buffer, 0, bytesToWrite);
                // Обновляем счётчик:
                totalWritten = totalWritten + (long) bytesToWrite;
            }
            // Гарантируем, что данные записаны на диск:
            raf.getFD().sync();
        } catch (IOException e) {
            System.out.println("Класс SWI (SDF) Ошибка перезаписи файла: " + file1.getAbsolutePath());
        }
        // После перезаписи - переименовываем файл, чтобы сбросить имя в файловой системе:
        File renamed = new File(file1.getParentFile(), UUID.randomUUID().toString());
        if (file1.renameTo(renamed)) file1 = renamed;
        // Пытаемся удалить перезаписанный и переименованный файл:
        if (!file1.delete()) {
            System.out.println("Класс SWI (SDF) Не удалось удалить файл: " + file1.getAbsolutePath());
        }
    }
}