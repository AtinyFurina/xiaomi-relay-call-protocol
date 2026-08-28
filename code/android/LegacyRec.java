import java.io.*;
import java.lang.reflect.*;

public class LegacyRec {
    public static void main(String[] args) throws Exception {
        Class.forName("android.os.Looper").getMethod("prepareMainLooper").invoke(null);
        int secs = args.length > 0 ? Integer.parseInt(args[0]) : 6;
        String file = args.length > 1 ? args[1] : "/data/local/tmp/legacy.wav";
        Class<?> arClass = Class.forName("android.media.AudioRecord");
        Class<?> mrClass = Class.forName("android.media.MediaRecorder$AudioSource");
        int src = mrClass.getField("VOICE_COMMUNICATION").getInt(null);
        System.out.println("VOICE_COMMUNICATION=" + src);
        int buf = (Integer) arClass.getMethod("getMinBufferSize", int.class, int.class, int.class).invoke(null, 8000, 16, 2);
        System.out.println("minbuf=" + buf);
        Object rec = arClass.getConstructor(int.class, int.class, int.class, int.class, int.class)
                .newInstance(src, 8000, 16, 2, Math.max(buf * 2, 8000));
        System.out.println("record=" + rec);
        arClass.getMethod("startRecording").invoke(rec);
        RandomAccessFile raf = new RandomAccessFile(file, "rw");
        raf.write(new byte[44]);
        int dataBytes = 0;
        short[] b = new short[1600];
        long end = System.currentTimeMillis() + secs * 1000L;
        while (System.currentTimeMillis() < end) {
            int n = (Integer) arClass.getMethod("read", short[].class, int.class, int.class).invoke(rec, b, 0, b.length);
            if (n > 0) { for (int i = 0; i < n; i++) { short v = b[i]; raf.write(v & 0xFF); raf.write((v >> 8) & 0xFF); } dataBytes += n * 2; }
        }
        writeWavHeader(raf, 8000, dataBytes);
        raf.close();
        arClass.getMethod("stop").invoke(rec);
        arClass.getMethod("release").invoke(rec);
        System.out.println("LEGACY DONE bytes=" + dataBytes);
        System.exit(0);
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
}
