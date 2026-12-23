package com.faze.burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import com.faze.burp.loader.CoreRunner;
import com.faze.burp.settings.BuildInfo;
import com.faze.burp.update.UpdateStore;

/**
 * Burp entry point. It only picks the FAZE version to run and hands over to it, see {@link CoreRunner}. This part
 * always comes from the JAR the user installed; everything in {@link FazeCore} is updated automatically.
 */
public final class FazeBurpExtension implements BurpExtension {

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("FAZE");
        UpdateStore store = BuildInfo.automaticUpdates()
                ? new UpdateStore(UpdateStore.defaultDirectory(BuildInfo.channel()), BuildInfo.channel()) : null;
        CoreRunner runner = new CoreRunner(api, BuildInfo.version(), BuildInfo.loader(), store);
        api.extension().registerUnloadingHandler(runner::unload);
        runner.start();
    }
}
