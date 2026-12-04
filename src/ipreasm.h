#pragma once
// O core Arduino vem com a remontagem de IP desligada; um INVITE de softphone passa fácil
// de 1500 bytes e se perderia. Chamar periodicamente depois que o Wi-Fi conectar.
void ipReasmInstall();
