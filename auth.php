<?php

function cekToken($conn) {

    // Mengambil token dari Header Authorization
    $headers = function_exists('getallheaders')
        ? getallheaders()
        : [];

    $authorization = $headers['Authorization']
        ?? $headers['authorization']
        ?? $_SERVER['HTTP_AUTHORIZATION']
        ?? '';

    // Memeriksa format Bearer Token
    if (!preg_match('/^Bearer\s+(\S+)$/i', $authorization, $match)) {
        http_response_code(401);

        echo json_encode([
            "status" => "error",
            "message" => "Token tidak ditemukan"
        ]);

        exit();
    }

    $token = $match[1];

    // Memeriksa token dan masa berlakunya
    $stmt = $conn->prepare(
        "SELECT id FROM api_tokens
         WHERE token = ?
         AND waktu_kadaluarsa > NOW()
         LIMIT 1"
    );

    $stmt->bind_param("s", $token);
    $stmt->execute();

    $result = $stmt->get_result();

    if ($result->num_rows === 0) {
        http_response_code(401);

        echo json_encode([
            "status" => "error",
            "message" => "Token tidak valid atau sudah kadaluarsa"
        ]);

        $stmt->close();
        exit();
    }

    $stmt->close();

    return true;
}

?>