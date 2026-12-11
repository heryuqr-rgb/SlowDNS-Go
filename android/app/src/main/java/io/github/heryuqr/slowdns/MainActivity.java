package io.github.heryuqr.slowdns;

import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.method.ScrollingMovementMethod;
import android.view.View;
import android.widget.EditText;
import android.widget.TextView;
import android.widget.Toast;

import io.github.heryuqr.slowdns.mobile.Mobile;

public class MainActivity extends Activity {

    private EditText resolverInput;
    private EditText zoneInput;
    private EditText passwordInput;
    private EditText listenInput;
    private TextView statusView;
    private TextView logView;
    private View startButton;
    private View stopButton;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable tick = new Runnable() {
        @Override
        public void run() {
            refresh();
            handler.postDelayed(this, 1000);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        resolverInput = findViewById(R.id.resolver);
        zoneInput = findViewById(R.id.zone);
        passwordInput = findViewById(R.id.password);
        listenInput = findViewById(R.id.listen);
        statusView = findViewById(R.id.status);
        logView = findViewById(R.id.log);
        startButton = findViewById(R.id.start);
        stopButton = findViewById(R.id.stop);

        logView.setMovementMethod(new ScrollingMovementMethod());

        SharedPreferences p = getPreferences(MODE_PRIVATE);
        resolverInput.setText(p.getString("resolver", ""));
        zoneInput.setText(p.getString("zone", ""));
        passwordInput.setText(p.getString("password", ""));
        listenInput.setText(p.getString("listen", "127.0.0.1:1080"));

        startButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startTunnel();
            }
        });
        stopButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                stopTunnel();
            }
        });

        statusView.setText(getString(R.string.status_stopped));
        refresh();
    }

    @Override
    protected void onResume() {
        super.onResume();
        handler.post(tick);
    }

    @Override
    protected void onPause() {
        super.onPause();
        handler.removeCallbacks(tick);
    }

    private void startTunnel() {
        String resolver = resolverInput.getText().toString().trim();
        String zone = zoneInput.getText().toString().trim();
        String password = passwordInput.getText().toString();
        String listen = listenInput.getText().toString().trim();
        if (resolver.isEmpty() || zone.isEmpty() || password.isEmpty()) {
            Toast.makeText(this, R.string.error_fields, Toast.LENGTH_LONG).show();
            return;
        }
        if (listen.isEmpty()) {
            listen = "127.0.0.1:1080";
        }

        SharedPreferences.Editor e = getPreferences(MODE_PRIVATE).edit();
        e.putString("resolver", resolver);
        e.putString("zone", zone);
        e.putString("password", password);
        e.putString("listen", listen);
        e.apply();

        Intent i = new Intent(this, TunnelService.class);
        i.setAction(TunnelService.ACTION_START);
        i.putExtra(TunnelService.EXTRA_RESOLVER, resolver);
        i.putExtra(TunnelService.EXTRA_ZONE, zone);
        i.putExtra(TunnelService.EXTRA_PASSWORD, password);
        i.putExtra(TunnelService.EXTRA_LISTEN, listen);
        startServiceCompat(i);
        handler.postDelayed(new Runnable() {
            @Override
            public void run() {
                refresh();
            }
        }, 500);
    }

    private void stopTunnel() {
        Intent i = new Intent(this, TunnelService.class);
        i.setAction(TunnelService.ACTION_STOP);
        startService(i);
        handler.postDelayed(new Runnable() {
            @Override
            public void run() {
                refresh();
            }
        }, 500);
    }

    private void startServiceCompat(Intent i) {
        if (android.os.Build.VERSION.SDK_INT >= 26) {
            startForegroundService(i);
            return;
        }
        startService(i);
    }

    private void refresh() {
        boolean running = TunnelService.isRunning();
        if (running) {
            statusView.setText(getString(R.string.status_running, TunnelService.listenAddr));
        } else {
            statusView.setText(getString(R.string.status_stopped));
        }
        startButton.setEnabled(!running);
        stopButton.setEnabled(running);
        String log;
        try {
            log = Mobile.Log();
        } catch (Throwable t) {
            log = t.toString();
        }
        if (TunnelService.lastError != null) {
            log = TunnelService.lastError + System.lineSeparator() + log;
        }
        logView.setText(log);
    }
}
