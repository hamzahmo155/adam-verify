package com.adam.nativebridge;

import android.app.Activity;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Local, harmless, debug-only state machine created after explorer freeze. */
public class TransferFixtureActivity extends Activity {
    private int state = 0;
    private LinearLayout panel;

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        setContentView(panel);
        render();
    }

    private void render() {
        panel.removeAllViews();
        TextView marker = new TextView(this);
        marker.setText(new String[] {"PANEL", "VIEW", "FRAME", "UST-OK"}[state]);
        if (state == 3) marker.setId(R.id.transfer_token);
        panel.addView(marker);
        if (state == 3) return;
        String[][] labels = {{"cobalt", "amber"}, {"ivory", "indigo"}, {"jade", "ochre"}};
        int[] advancing = {1, 0, 1};
        for (int i = 0; i < 2; i++) {
            final int index = i;
            Button option = new Button(this);
            option.setText(labels[state][i]);
            option.setOnClickListener(v -> {
                if (index == advancing[state]) { state++; render(); }
            });
            panel.addView(option);
        }
    }
}
