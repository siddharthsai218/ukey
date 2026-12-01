package org.ukey

import android.app.Activity
import android.content.Intent
import android.graphics.ImageFormat
import android.hardware.Camera
import android.os.Bundle
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.TextView
import com.google.zxing.BinaryBitmap
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader

/** Reads one invitation locally; the camera and frames belong only to this activity. */
@Suppress("DEPRECATION")
class ScanActivity : Activity(), SurfaceHolder.Callback {
    private var camera: Camera? = null
    private lateinit var preview: SurfaceView
    private var surfaceReady = false
    private var resumed = false
    private val worker = java.util.concurrent.Executors.newSingleThreadExecutor()

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        title = "Scan laptop invitation"
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        preview = SurfaceView(this)
        val body = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        body.addView(TextView(this).apply {
            text = "Point the camera at the pairing code on your laptop."
            setPadding(24, 24, 24, 24)
        })
        body.addView(preview, LinearLayout.LayoutParams(-1, 0, 1f))
        body.addView(android.widget.Button(this).apply {
            text = "Enter invitation manually"
            setOnClickListener { finish() }
        })
        setContentView(body)
        preview.holder.addCallback(this)
    }

    override fun onResume() { super.onResume(); resumed = true; startCamera() }
    override fun onDestroy() { worker.shutdownNow(); super.onDestroy() }
    override fun onPause() { resumed = false; stopCamera(); super.onPause() }
    override fun surfaceCreated(holder: SurfaceHolder) { surfaceReady = true; startCamera() }
    override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) = Unit
    override fun surfaceDestroyed(holder: SurfaceHolder) { surfaceReady = false; stopCamera() }

    private fun startCamera() {
        if (!surfaceReady || !resumed || camera != null) return
        try {
            val cameraId = (0 until Camera.getNumberOfCameras()).firstOrNull {
                val info = Camera.CameraInfo()
                Camera.getCameraInfo(it, info)
                info.facing == Camera.CameraInfo.CAMERA_FACING_BACK
            } ?: 0
            val c = Camera.open(cameraId)
            camera = c
            val p = c.parameters
            p.previewFormat = ImageFormat.NV21
            val size = p.supportedPreviewSizes.filter { it.width in 640..1280 }.maxByOrNull { it.width }
            if (size != null) p.setPreviewSize(size.width, size.height)
            if (Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE in p.supportedFocusModes.orEmpty()) {
                p.focusMode = Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE
            }
            c.parameters = p
            val info = Camera.CameraInfo().also { Camera.getCameraInfo(cameraId, it) }
            val rotation = windowManager.defaultDisplay.rotation * 90
            c.setDisplayOrientation((info.orientation - rotation + 360) % 360)
            c.setPreviewDisplay(preview.holder)
            c.startPreview()
            requestFrame(c)
        } catch (_: Exception) {
            setResult(RESULT_CANCELED, Intent().putExtra("error", "Camera unavailable. Use Paste invitation."))
            finish()
        }
    }

    private fun requestFrame(c: Camera) {
        c.setOneShotPreviewCallback { data, source ->
            if (source !== camera || isFinishing) return@setOneShotPreviewCallback
            val size = source.parameters.previewSize
            worker.execute {
                val raw = try {
                    val y = PlanarYUVLuminanceSource(data, size.width, size.height, 0, 0, size.width, size.height, false)
                    QRCodeReader().decode(BinaryBitmap(HybridBinarizer(y))).text.also { Invitation.parse(it) }
                } catch (_: Exception) {
                    null
                }
                runOnUiThread {
                    if (camera !== c || isFinishing || isDestroyed) return@runOnUiThread
                    if (raw != null) {
                        setResult(RESULT_OK, Intent().putExtra("invitation", raw))
                        finish()
                    } else {
                        preview.postDelayed({ if (camera === c) requestFrame(c) }, 120L)
                    }
                }
            }
        }
    }

    private fun stopCamera() {
        val c = camera ?: return
        camera = null
        try { c.setPreviewCallback(null); c.stopPreview() } finally { c.release() }
    }
}
