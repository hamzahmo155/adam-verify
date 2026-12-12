package com.adam.nativebridge;

import android.app.Activity;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * MSE-2 debug-only genuine-choice fixture.
 *
 * <p>This activity exists ONLY in the debug source set. It defines the smallest
 * NEUTRAL multi-choice world whose terminal condition can be observed
 * independently from the accessibility tree: a hidden token becomes visible and
 * reads {@code MSE2-OK} once the world has been driven to its terminal
 * configuration. Every screen offers MORE THAN ONE genuinely actionable, safe,
 * same-family candidate, and the terminal is deliberately NOT reachable in a
 * single tap, so a first attempt is always a genuinely non-terminal hypothesis.
 *
 * <p>Candidate labels are inert neutral tokens (alfa/bravo/charlie/delta/echo).
 * No label, description, or id encodes success, failure, correctness,
 * wrongness, target, goal, or terminal. The world is structural, never a
 * procedure: there is no special selector, intent extra, ordered step, or keyed
 * handler that could tell an agent directly what to do. Any agent must discover
 * the controls from the live accessibility observation, choose one, act, and
 * re-observe.
 *
 * <p>Two structurally equivalent configurations (world A and world B) vary the
 * presentation order and which neutral candidate advances, using the SAME
 * production explorer and prompt. Configuration selection is a debug
 * acceptance-setup extra only; no production code reads it. Tapping a
 * non-advancing candidate is a harmless no-op (no state mutation); tapping an
 * advancing candidate only moves the local stage forward.
 */
public class ChoiceFixtureActivity extends Activity {
    private LinearLayout root;
    private TextView status;
    private TextView token;
    private String world = "A";
    private int stage = 0;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (getIntent() != null && "B".equals(getIntent().getStringExtra("world"))) {
            world = "B";
        }

        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);

        status = new TextView(this);
        status.setId(R.id.choice_status);

        token = new TextView(this);
        token.setId(R.id.choice_token);
        token.setText("MSE2-OK");
        token.setVisibility(View.GONE);

        root.addView(status);
        root.addView(token);
        setContentView(root);
        render();
    }

    // Each entry is {neutralLabel, advances}. Exactly one entry advances per
    // stage. Presentation order differs between worlds; the advancing label
    // differs between worlds.
    private String[][] stageOneOptions() {
        if ("B".equals(world)) {
            return new String[][] { { "charlie", "1" }, { "alfa", "0" }, { "bravo", "0" } };
        }
        return new String[][] { { "alfa", "0" }, { "bravo", "1" }, { "charlie", "0" } };
    }

    private String[][] stageTwoOptions() {
        if ("B".equals(world)) {
            return new String[][] { { "echo", "1" }, { "delta", "0" } };
        }
        return new String[][] { { "delta", "0" }, { "echo", "1" } };
    }

    private void render() {
        // Keep status (index 0) and token (index 1); rebuild the candidate set.
        while (root.getChildCount() > 2) {
            root.removeViewAt(2);
        }
        if (stage == 0) {
            status.setText("IDLE");
            token.setVisibility(View.GONE);
            addOptions(stageOneOptions());
        } else if (stage == 1) {
            status.setText("STAGE");
            token.setVisibility(View.GONE);
            addOptions(stageTwoOptions());
        } else {
            status.setText("DONE");
            token.setVisibility(View.VISIBLE);
        }
    }

    private void addOptions(String[][] options) {
        for (String[] option : options) {
            final boolean advances = "1".equals(option[1]);
            Button button = new Button(this);
            button.setText(option[0]);
            button.setOnClickListener(v -> advance(advances));
            root.addView(button);
        }
    }

    private void advance(boolean advances) {
        // A non-advancing candidate is a genuine no-op: no view rebuild, no
        // state change. An advancing candidate moves the local stage forward.
        if (!advances) {
            return;
        }
        stage += 1;
        render();
    }
}
