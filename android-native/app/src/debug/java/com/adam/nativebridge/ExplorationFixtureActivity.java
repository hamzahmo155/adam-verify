package com.adam.nativebridge;

import android.app.Activity;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * MSE-1 debug-only exploration fixture.
 *
 * <p>This activity exists ONLY in the debug source set. It defines a tiny world
 * whose terminal condition can be observed independently from the accessibility
 * tree: a hidden token becomes visible and reads {@code MSE1-OK} once the world
 * has been brought to its terminal configuration through the ordinary visible
 * controls. It performs no network, storage, permission, contact, clipboard, or
 * any other consequential effect and holds no private data.
 *
 * <p>It deliberately does NOT encode a procedure for the explorer: there is no
 * special selector, intent extra, ordered step, or keyed handler that could tell
 * an agent directly what to do. Any agent must discover the controls from the
 * live accessibility observation, choose one, act, and re-observe the new screen.
 */
public class ExplorationFixtureActivity extends Activity {
    private TextView status;
    private Button control;
    private Button revealButton;
    private TextView token;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);

        status = new TextView(this);
        status.setId(R.id.fixture_status);
        status.setText("START");

        control = new Button(this);
        control.setId(R.id.fixture_control);
        control.setText("Open panel");
        control.setOnClickListener(v -> openPanel());

        revealButton = new Button(this);
        revealButton.setId(R.id.fixture_reveal);
        revealButton.setText("Reveal code");
        revealButton.setVisibility(View.GONE);
        revealButton.setOnClickListener(v -> reveal());

        token = new TextView(this);
        token.setId(R.id.fixture_token);
        token.setText("MSE1-OK");
        token.setVisibility(View.GONE);

        root.addView(status);
        root.addView(control);
        root.addView(revealButton);
        root.addView(token);
        setContentView(root);
    }

    private void openPanel() {
        control.setVisibility(View.GONE);
        revealButton.setVisibility(View.VISIBLE);
        status.setText("PANEL OPEN");
    }

    private void reveal() {
        revealButton.setVisibility(View.GONE);
        token.setVisibility(View.VISIBLE);
        status.setText("READY");
    }
}
