package io.github.heryuqr.slowdns;

import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.VpnService;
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

    private static final int REQUEST_VPN = 1001;

    private EditText serverInput;
    private EditText zoneInput;
    private EditText usernameInput;
    private EditText passwordInput;
    private EditText sshPortInput;
    private EditText pubkeyInput;
    private EditText dnsInput;
    private TextView statusView;
    private TextView logView;
    private View connectButton;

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

        serverInput = findViewById(R.id.server);
        zoneInput = findViewById(R.id.zone);
        usernameInput = findViewById(R.id.username);
        passwordInput = findViewById(R.id.password);
        sshPortInput = findViewById(R.id.ssh_port);
        pubkeyInput = findViewById(R.id.pubkey);
        dnsInput = findViewById(R.id.dns);
        statusView = findViewById(R.id.status);
        logView = findViewById(R.id.log);
        connectButton = findViewById(R.id.connect);

        logView.setMovementMethod(new ScrollingMovementMethod());

        SharedPreferences p = getPreferences(MODE_PRIVATE);
        serverInput.setText(p.getString("resolver", ""));
        zoneInput.setText(p.getString("zone", ""));
        usernameInput.setText(p.getString("username", ""));
        passwordInput.setText(p.getString("password", ""));
        sshPortInput.setText(p.getString("ssh_port", "22"));
        pubkeyInput.setText(p.getString("pubkey", ""));
        dnsInput.setText(p.getString("dns", "1.1.1.1:53"));

        connectButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (TunnelService.isRunning()) {
                    stopTunnel();
                } else {
                    requestStart();
                }
            }
        });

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

    private void requestStart() {
        String server = serverInput.getText().toString().trim();
        String zone = zoneInput.getText().toString().trim();
        String username = usernameInput.getText().toString().trim();
        String password = passwordInput.getText().toString();
        String sshPort = sshPortInput.getText().toString().trim();
        String pubkey = pubkeyInput.getText().toString().trim();
        String dns = dnsInput.getText().toString().trim();
        if (server.isEmpty() || zone.isEmpty() || username.isEmpty()) {
            Toast.makeText(this, R.string.error_fields, Toast.LENGTH_LONG).show();
            return;
        }
        if (password.isEmpty() && pubkey.isEmpty()) {
            Toast.makeText(this, R.string.error_auth, Toast.LENGTH_LONG).show();
            return;
        }
        if (sshPort.isEmpty()) {
            sshPort = "22";
            sshPortInput.setText(sshPort);
        }
        int sshPortNumber;
        try {
            sshPortNumber = Integer.parseInt(sshPort);
        } catch (NumberFormatException ex) {
            sshPortNumber = 0;
        }
        if (sshPortNumber < 1 || sshPortNumber > 65535) {
            Toast.makeText(this, R.string.error_ssh_port, Toast.LENGTH_LONG).show();
            return;
        }
        if (dns.isEmpty()) {
            dns = "1.1.1.1:53";
            dnsInput.setText(dns);
        }
        if (!server.contains(":")) {
            server = server + ":53";
            serverInput.setText(server);
        }
        if (!dns.contains(":")) {
            dns = dns + ":53";
            dnsInput.setText(dns);
        }

        SharedPreferences.Editor e = getPreferences(MODE_PRIVATE).edit();
        e.putString("resolver", server);
        e.putString("zone", zone);
        e.putString("username", username);
        e.putString("password", password);
        e.putString("ssh_port", sshPort);
        e.putString("pubkey", pubkey);
        e.putString("dns", dns);
        e.apply();

        Intent prep = VpnService.prepare(this);
        if (prep != null) {
            startActivityForResult(prep, REQUEST_VPN);
            return;
        }
        startTunnel();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQUEST_VPN) {
            return;
        }
        if (resultCode == RESULT_OK) {
            startTunnel();
        } else {
            Toast.makeText(this, R.string.error_vpn_permission, Toast.LENGTH_LONG).show();
        }
    }

    private void startTunnel() {
        SharedPreferences p = getPreferences(MODE_PRIVATE);
        Intent i = new Intent(this, TunnelService.class);
        i.setAction(TunnelService.ACTION_START);
        i.putExtra(TunnelService.EXTRA_RESOLVER, p.getString("resolver", ""));
        i.putExtra(TunnelService.EXTRA_ZONE, p.getString("zone", ""));
        i.putExtra(TunnelService.EXTRA_USERNAME, p.getString("username", ""));
        i.putExtra(TunnelService.EXTRA_PASSWORD, p.getString("password", ""));
        i.putExtra(TunnelService.EXTRA_SSH_PORT, p.getString("ssh_port", "22"));
        i.putExtra(TunnelService.EXTRA_PUBKEY, p.getString("pubkey", ""));
        i.putExtra(TunnelService.EXTRA_DNS, p.getString("dns", "1.1.1.1:53"));
        startServiceCompat(i);
        handler.postDelayed(new Runnable() {
            @Override
            public void run() {
                refresh();
            }
        }, 700);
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
            statusView.setText(getString(R.string.status_running, TunnelService.sshTarget));
            connectButton.setBackgroundResource(R.drawable.button_stop);
            ((TextView) connectButton).setText(R.string.disconnect);
        } else {
            statusView.setText(R.string.status_stopped);
            connectButton.setBackgroundResource(R.drawable.button);
            ((TextView) connectButton).setText(R.string.connect);
        }
        String log;
        try {
            log = Mobile.log();
        } catch (Throwable t) {
            log = t.toString();
        }
        if (TunnelService.lastError != null) {
            log = TunnelService.lastError + System.lineSeparator() + log;
        }
        logView.setText(log);
    }
}
