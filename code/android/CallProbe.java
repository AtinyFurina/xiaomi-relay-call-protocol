import java.io.*;
import java.lang.reflect.*;

public class CallProbe {
    static Object audioManager;
    static Class<?> amClass, afClass;

    public static void main(String[] args) throws Exception {
        Class.forName("android.os.Looper").getMethod("prepareMainLooper").invoke(null);
        Class<?> atClass = Class.forName("android.app.ActivityThread");
        Object at = atClass.getDeclaredMethod("systemMain").invoke(null);
        Object ctx = atClass.getMethod("getSystemContext").invoke(at);
        audioManager = ctx.getClass().getMethod("getSystemService", String.class).invoke(ctx, "audio");
        amClass = Class.forName("android.media.AudioManager");
        afClass = Class.forName("android.media.AudioFormat");

        String mode = args.length > 0 ? args[0] : "duplex";
        int seconds = args.length > 1 ? Integer.parseInt(args[1]) : 12;
        String file = args.length > 2 ? args[2] : "/data/local/tmp/downlink.wav";

        System.out.println("interceptable=" + isInterceptable());
        System.out.println("mode=" + mode + " seconds=" + seconds + " file=" + file);

        try {
            if (mode.equals("extract") || mode.equals("duplex")) {
                Thread t = new Thread(() -> {
                    try { extract(seconds, file); } catch (Throwable e) { System.out.println("EXTRACT THREAD FAILED: " + cause(e)); }
                });
                t.setDaemon(false);
                t.start();
                if (mode.equals("extract")) t.join();
            }
            if (mode.equals("inject") || mode.equals("duplex")) {
                inject(seconds);
            }
            System.out.println("ALL DONE");
        } finally {
            setModeQuiet(0);
        }
        System.exit(0);
    }

    static boolean isInterceptable() throws Exception {
        Method m = amClass.getDeclaredMethod("isPstnCallAudioInterceptable");
        m.setAccessible(true);
        return (Boolean) m.invoke(audioManager);
    }

    static Object makeFormat(int rate, boolean isOutput) throws Exception {
        Class<?> b = Class.forName("android.media.AudioFormat$Builder");
        Object builder = b.getConstructor().newInstance();
        b.getMethod("setSampleRate", int.class).invoke(builder, rate);
        b.getMethod("setChannelMask", int.class).invoke(builder, isOutput ? 4 : 16);
        b.getMethod("setEncoding", int.class).invoke(builder, 2);
        return b.getMethod("build").invoke(builder);
    }

    static void setModeQuiet(int mode) {
        try { amClass.getMethod("setMode", int.class).invoke(audioManager, mode); System.out.println("setMode(" + mode + ") ok"); }
        catch (Throwable t) { System.out.println("setMode(" + mode + ") failed: " + cause(t)); }
    }

    static void extract(int seconds, String file) throws Exception {
        setModeQuiet(2);
        Method m = amClass.getDeclaredMethod("getCallDownlinkExtractionAudioRecord", afClass);
        m.setAccessible(true);
        Object rec = null;
        int rate = 8000;
        try { rec = m.invoke(audioManager, makeFormat(rate, false)); }
        catch (Throwable t) { System.out.println("8k create failed: " + cause(t) + "; trying 16k"); rate = 16000;
            rec = m.invoke(audioManager, makeFormat(rate, false));
        }
        System.out.println("AudioRecord created @" + rate + ": " + rec);
        Class<?> recClass = Class.forName("android.media.AudioRecord");
        recClass.getMethod("startRecording").invoke(rec);
        RandomAccessFile raf = new RandomAccessFile(file, "rw");
        raf.write(new byte[44]);
        int dataBytes = 0;
        short[] buf = new short[rate / 5];
        long end = System.currentTimeMillis() + seconds * 1000L;
        while (System.currentTimeMillis() < end) {
            int n = (Integer) recClass.getMethod("read", short[].class, int.class, int.class).invoke(rec, buf, 0, buf.length);
            if (n > 0) {
                for (int i = 0; i < n; i++) {
                    short v = buf[i];
                    raf.write(v & 0xFF);
                    raf.write((v >> 8) & 0xFF);
                }
                dataBytes += n * 2;
            }
        }
        writeWavHeader(raf, rate, dataBytes);
        raf.close();
        recClass.getMethod("stop").invoke(rec);
        recClass.getMethod("release").invoke(rec);
        System.out.println("EXTRACT DONE bytes=" + dataBytes + " rate=" + rate + " file=" + file);
    }

    static void writeWavHeader(RandomAccessFile raf, int rate, int dataBytes) throws Exception {
        raf.seek(0);
        ByteArrayOutputStream h = new ByteArrayOutputStream();
        DataOutputStream d = new DataOutputStream(h);
        d.writeBytes("RIFF");
        writeLE(d, 36 + dataBytes);
        d.writeBytes("WAVE");
        d.writeBytes("fmt ");
        writeLE(d, 16);
        writeLES(d, 1);
        writeLES(d, 1);
        writeLE(d, rate);
        writeLE(d, rate * 2);
        writeLES(d, 2);
        writeLES(d, 16);
        d.writeBytes("data");
        writeLE(d, dataBytes);
        raf.write(h.toByteArray());
    }

    static void writeLE(DataOutputStream d, int v) throws Exception {
        d.write(v & 0xFF); d.write((v >> 8) & 0xFF); d.write((v >> 16) & 0xFF); d.write((v >> 24) & 0xFF);
    }

    static void writeLES(DataOutputStream d, int v) throws Exception {
        d.write(v & 0xFF); d.write((v >> 8) & 0xFF);
    }

    static void inject(int seconds) throws Exception {
        setModeQuiet(2);
        Method m = amClass.getDeclaredMethod("getCallUplinkInjectionAudioTrack", afClass);
        m.setAccessible(true);
        Object track = null;
        int rate = 8000;
        try { track = m.invoke(audioManager, makeFormat(rate, true)); }
        catch (Throwable t) { System.out.println("8k create failed: " + cause(t) + "; trying 16k"); rate = 16000;
            track = m.invoke(audioManager, makeFormat(rate, true));
        }
        System.out.println("AudioTrack created @" + rate + ": " + track);
        Class<?> trClass = Class.forName("android.media.AudioTrack");
        trClass.getMethod("play").invoke(track);
        int freq = 1000;
        short[] sine = new short[rate / 10];
        short[] silence = new short[rate / 10];
        for (int i = 0; i < sine.length; i++) sine[i] = (short) (Math.sin(2 * Math.PI * freq * i / rate) * 8000);
        long end = System.currentTimeMillis() + seconds * 1000L;
        int seg = 0;
        long segStart = System.currentTimeMillis();
        long silent1 = 2000L, tone = 5000L;
        while (System.currentTimeMillis() < end) {
            long el = System.currentTimeMillis() - segStart;
            boolean inTone = el >= silent1 && el < silent1 + tone;
            short[] data = inTone ? sine : silence;
            trClass.getMethod("write", short[].class, int.class, int.class).invoke(track, data, 0, data.length);
            if (el >= silent1 + tone && seg == 0) { seg = 1; }
        }
        trClass.getMethod("stop").invoke(track);
        trClass.getMethod("release").invoke(track);
        System.out.println("INJECT DONE (2s silence, 5s 1kHz tone, rest silence)");
    }

    static String cause(Throwable t) {
        Throwable c = t;
        while (c.getCause() != null) c = c.getCause();
        return c.getClass().getSimpleName() + ": " + c.getMessage();
    }
}
