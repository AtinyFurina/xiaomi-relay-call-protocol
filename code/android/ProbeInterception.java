import java.lang.reflect.Method;

public class ProbeInterception {
    public static void main(String[] args) {
        try {
            Class.forName("android.os.Looper").getMethod("prepareMainLooper").invoke(null);
            Class<?> atClass = Class.forName("android.app.ActivityThread");
            Object at = atClass.getDeclaredMethod("systemMain").invoke(null);
            Object ctx = atClass.getMethod("getSystemContext").invoke(at);
            Object am = ctx.getClass().getMethod("getSystemService", String.class).invoke(ctx, "audio");
            Class<?> amClass = Class.forName("android.media.AudioManager");
            System.out.println("AudioManager obtained: " + (am != null ? am.getClass().getName() : "NULL"));

            try {
                Method m = amClass.getDeclaredMethod("isPstnCallAudioInterceptable");
                m.setAccessible(true);
                System.out.println("isPstnCallAudioInterceptable = " + m.invoke(am));
            } catch (Throwable t) {
                System.out.println("isPstnCallAudioInterceptable FAILED: " + t.getClass().getName() + ": " + t.getMessage());
            }

            Class<?> afClass = Class.forName("android.media.AudioFormat");
            try {
                Method m = amClass.getDeclaredMethod("getCallUplinkInjectionAudioTrack", afClass);
                System.out.println("getCallUplinkInjectionAudioTrack: EXISTS " + m);
            } catch (Throwable t) {
                System.out.println("getCallUplinkInjectionAudioTrack: MISSING (" + t.getMessage() + ")");
            }
            try {
                Method m = amClass.getDeclaredMethod("getCallDownlinkExtractionAudioRecord", afClass);
                System.out.println("getCallDownlinkExtractionAudioRecord: EXISTS " + m);
            } catch (Throwable t) {
                System.out.println("getCallDownlinkExtractionAudioRecord: MISSING (" + t.getMessage() + ")");
            }

            try {
                Class<?> b = Class.forName("android.media.AudioFormat$Builder");
                Object builder = b.getConstructor().newInstance();
                Method ssr = b.getMethod("setSampleRate", int.class);
                Method scm = b.getMethod("setChannelMask", int.class);
                Method se = b.getMethod("setEncoding", int.class);
                ssr.invoke(builder, 8000);
                scm.invoke(builder, 16);
                se.invoke(builder, 2);
                Object af = b.getMethod("build").invoke(builder);
                Method m = amClass.getDeclaredMethod("getCallDownlinkExtractionAudioRecord", afClass);
                m.setAccessible(true);
                Object rec = m.invoke(am, af);
                System.out.println("Downlink AudioRecord created (no call): " + rec);
            } catch (Throwable t) {
                System.out.println("Downlink AudioRecord creation (expected fail outside call): " + t.getClass().getName() + ": " + t.getMessage());
            }
        } catch (Throwable t) {
            System.out.println("FATAL: " + t);
            t.printStackTrace();
        }
    }
}
