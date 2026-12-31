package dev.unkernel.demo;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

public class MainActivity extends Activity {
    private static final String TAG = "UnkernelDemo";

    static {
        System.loadLibrary("unkernel_demo");
    }

    private static native String runUnkernelVm(String appHome, String cacheDir, String workDir);

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ScrollView sv = new ScrollView(this);
        TextView tv = new TextView(this);
        tv.setText("Booting unkernel-rs inside Android untrusted_app...");
        tv.setPadding(32, 64, 32, 32);
        sv.addView(tv);
        setContentView(sv);

        new Thread(() -> {
            String output;
            try {
                File homeDir = new File(getFilesDir(), "uk-home");
                homeDir.mkdirs();
                homeDir.setReadable(true, true);
                homeDir.setWritable(true, true);
                homeDir.setExecutable(true, true);

                File cacheDir = new File(getFilesDir(), "uk-cache");
                cacheDir.mkdirs();

                File workDir = new File(getFilesDir(), "work");
                workDir.mkdirs();
                try (FileOutputStream fos = new FileOutputStream(new File(workDir, "orig.txt"))) {
                    fos.write("from-android-app\n".getBytes(StandardCharsets.UTF_8));
                }

                output = runUnkernelVm(
                        homeDir.getAbsolutePath(),
                        cacheDir.getAbsolutePath(),
                        workDir.getAbsolutePath());
            } catch (Throwable t) {
                output = "FAIL\n" + Log.getStackTraceString(t);
            }
            for (String line : output.split("\n")) {
                Log.i(TAG, line);
            }
            final String finalOut = output;
            runOnUiThread(() -> tv.setText(finalOut));
        }).start();
    }
}
