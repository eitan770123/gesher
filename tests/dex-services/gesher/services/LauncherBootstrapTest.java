/* Copyright (C) 2026 The Gesher Authors; SPDX-License-Identifier: Apache-2.0 */
package gesher.services;

import android.system.Os;
import com.gesher.app.Main;
import com.gesher.app.graphics.GraphicsDebug;

/** A fresh ART process per case: native graphics registration runs only once. */
public final class LauncherBootstrapTest {
    public static void main(String[] args) throws Exception {
        String root = System.getenv("ANDROID_ROOT");
        String renderer = "GESHER_HWUI_RENDERER";
        boolean failure = "missing".equals(args[0]);
        boolean override = "override".equals(args[0]);
        if (override) Os.setenv(renderer, "skiagl", true);
        else Os.unsetenv(renderer);
        String resources = root + (failure ? "/missing-framework.apk" : "/framework/framework-res.apk");
        try {
            Main.bootstrapLaunchClient("launcher-test", root + "/build.prop", resources);
            if (failure) throw new AssertionError("accepted nonexistent framework");
        } catch (IllegalStateException error) {
            if (!failure || !error.getMessage().contains(resources)) throw error;
        }
        if (override) {
            // ANGLE can fall back to CPU on a machine without a graphics device.
            if (!"skiagl".equals(System.getenv(renderer))
                    || !GraphicsDebug.rendererDetail().contains("GESHER_HWUI_RENDERER=skiagl")) {
                throw new AssertionError("explicit renderer was lost");
            }
        } else if (System.getenv(renderer) != null || !"skiacpu".equals(GraphicsDebug.renderer())) {
            throw new AssertionError("unexpected launcher pipeline or leaked renderer");
        }
        System.out.println("LauncherBootstrapTest passed: " + args[0]);
    }
}
