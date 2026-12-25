package com.glue.deltaloader;
import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
public class MainActivity extends Activity {
    static { System.loadLibrary("deltaloader"); System.loadLibrary("deltaexec"); }
    static native String loadEngine(String libPath, String rwPath);
    static native String runExecutor(String engineSearch, String source);
    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        String r;
        try {
            String dir = getApplicationInfo().nativeLibraryDir;
            Log.i("DeltaLoader","nativeLibraryDir="+dir);
            r = loadEngine(dir+"/libzstd-orig.so", dir+"/libglue_rw_full.so");
            Log.i("DeltaLoader","ENGINE:\n"+r);
            String script = "local function add(a, b) return a + b end\nlocal s = 0\nfor i = 1, 10 do s = s + i end\nprint('sum', s)\nprint('add', add(s, 5))\nreturn s";
            r = runExecutor("libzstd-orig.so", script);
            Log.i("DeltaLoader","EXEC:\n"+r);
        } catch (Throwable t) { r = "ERR " + Log.getStackTraceString(t); Log.e("DeltaLoader", r); }
        try { java.io.FileOutputStream fos = new java.io.FileOutputStream(getFilesDir()+"/deltaloader.log"); fos.write(r.getBytes("UTF-8")); fos.close(); } catch(Exception e){}
    }
}