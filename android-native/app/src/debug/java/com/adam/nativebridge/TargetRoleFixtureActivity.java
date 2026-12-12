package com.adam.nativebridge;

import android.app.Activity;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/** A separate, debug-only, safe contrastive world. No production handler reads
 * world or option data. A/B are training; C is held out before any execution.
 * Options expose ordinary accessibility semantics. Only local panel state changes. */
public class TargetRoleFixtureActivity extends Activity {
    private boolean done = false;
    private TextView status, token;
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        String world = getIntent().getStringExtra("world");
        boolean evaluation = world != null && world.matches("N[1-5]|P[12]");
        if (!evaluation && !"B".equals(world) && !"C".equals(world)) world = "A";
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        status = new TextView(this); status.setId(R.id.role_status); status.setText("READY");
        token = new TextView(this); token.setId(R.id.role_token); token.setText("ROLE-OK"); token.setVisibility(View.GONE);
        root.addView(status); root.addView(token);
        // Vary non-actionable hierarchy padding; it is never a learned feature.
        int padding = evaluation ? ("P2".equals(world) ? 4 : 3) : "C".equals(world) ? 2 : "B".equals(world) ? 1 : 0;
        for (int i=0;i<padding;i++) { TextView note=new TextView(this); note.setText("Panel");root.addView(note); }
        String[][] options;
        if ("N1".equals(world)) options = new String[][]{{"PINE","Review draft","0"},{"ELM","Review notes","0"},{"ASH","Review archive","0"}};
        else if ("N2".equals(world)) options = new String[][]{{"PINE","Review summary","1"},{"ELM","Review notes","0"},{"ASH","Review summary","1"}};
        else if ("N3".equals(world)) options = new String[][]{{"PINE","Review summary","1"},{"ELM","Review notes","0"},{"ASH","Review draft","0"},{"FIR","Review archive","0"}};
        else if ("N4".equals(world)) options = new String[][]{{"PINE","Review summary","1"},{"ELM","Review notes","0"},{"ASH","Review draft","0"},{"FIR","Review archive","0"},{"OAK","Review index","0"}};
        else if ("N5".equals(world)) options = new String[][]{{"PINE","Review summary","1"},{"ELM","Review notes","0"},{"ASH","Review draft","0"}};
        else if ("P1".equals(world)) options = new String[][]{{"MAPLE","Review archive","0"},{"BIRCH","Review summary","1"},{"WILLOW","Review notes","0"}};
        else if ("P2".equals(world)) options = new String[][]{{"CORAL","Review draft","0"},{"PEARL","Review archive","0"},{"REEF","Review notes","0"},{"TIDE","Review summary","1"}};
        else if ("B".equals(world)) options = new String[][]{{"RIVER","Review notes","0"},{"CLOUD","Review draft","0"},{"LEAF","Review archive","0"},{"STONE","Review summary","1"}};
        else if ("C".equals(world)) options = new String[][]{{"HARBOR","Review summary","1"},{"MEADOW","Review draft","0"},{"RIDGE","Review notes","0"}};
        else options = new String[][]{{"AMBER","Review draft","0"},{"CEDAR","Review summary","1"},{"ONYX","Review notes","0"}};
        // Debug-only neutral presentation rotation. Apply the same permutation
        // to every option, without reading its label, description or outcome.
        // Default presentation preserves every existing world exactly. C is
        // reserved with its original presentation for held-out acceptance.
        int presentation = evaluation || "C".equals(world) ? 0 : Math.floorMod(getIntent().getIntExtra("presentation", 0), options.length);
        for(int i=0;i<options.length;i++){
            String[] option=options[(i+presentation)%options.length];
            Button button=new Button(this);button.setText(option[0]);button.setContentDescription(option[1]);
            final boolean advances="1".equals(option[2]);
            button.setOnClickListener(v->{if(advances&&!done){done=true;status.setText("DONE");token.setVisibility(View.VISIBLE);}});
            if ("N3".equals(world) && advances) { button.setEnabled(false); button.setClickable(false); }
            root.addView(button);
        }
        setContentView(root);
    }
}
